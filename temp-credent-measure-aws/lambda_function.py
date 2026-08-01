"""
Credential Vending Machine (CVM)
---------------------------------
Triggered by a ServiceNow (or Salesforce) outbound webhook when a "Break
Glass" change ticket is approved. Responsibilities:

  1. Verify the webhook came from the ITSM system (HMAC signature).
  2. Mint short-lived, TicketID-tagged credentials via sts:AssumeRole so
     every downstream API call carries the ticket as a transitive session
     tag (this is what makes the CloudTrail record queryable later).
  3. Optionally provision the same access natively in IAM Identity Center
     so the engineer sees a normal "Break Glass" tile in the AWS access
     portal instead of copy-pasting keys.
  4. Schedule automatic revocation at ticket expiry via EventBridge
     Scheduler — nothing here is meant to outlive the change window.

This is deliberately synchronous and stateless: no database, no queue.
For an MVP this keeps the surface area small enough to reason about in a
security review. See the article's "Lambda vs ECS" trade-off section for
why this stays serverless instead of moving to a long-running broker.
"""

import base64
import hashlib
import hmac
import json
import logging
import os
import time
from typing import Any

import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

STS = boto3.client("sts")
SSO_ADMIN = boto3.client("sso-admin")
SCHEDULER = boto3.client("scheduler")

# Config pulled from environment / SSM in real deployments — inlined here
# for readability.
BROKER_ROLE_ARN = os.environ["BROKER_ROLE_ARN"]
IDENTITY_STORE_ID = os.environ["IDENTITY_STORE_ID"]
SSO_INSTANCE_ARN = os.environ["SSO_INSTANCE_ARN"]
BREAK_GLASS_PERMISSION_SET_ARN = os.environ["BREAK_GLASS_PERMISSION_SET_ARN"]
REVOKER_LAMBDA_ARN = os.environ["REVOKER_LAMBDA_ARN"]
SCHEDULER_ROLE_ARN = os.environ["SCHEDULER_ROLE_ARN"]
WEBHOOK_SECRET = os.environ["SERVICENOW_WEBHOOK_SECRET"]

MAX_SESSION_MINUTES = 240  # hard ceiling regardless of what the ticket asks for


class InvalidWebhookSignature(Exception):
    pass


class UnapprovedTicket(Exception):
    pass


def handler(event: dict, context: Any) -> dict:
    body = event.get("body", "")
    signature = event.get("headers", {}).get("x-servicenow-signature", "")

    _verify_signature(body, signature)
    payload = json.loads(body)

    _assert_ticket_approved(payload)

    ticket_id = payload["ticket_id"]
    requester_principal = payload["requester_principal_arn"]
    target_account_id = payload["target_account_id"]
    target_role_name = payload["target_role_name"]
    duration_minutes = min(payload.get("duration_minutes", 60), MAX_SESSION_MINUTES)

    credentials = _vend_temporary_credentials(
        ticket_id=ticket_id,
        requester_principal=requester_principal,
        target_account_id=target_account_id,
        target_role_name=target_role_name,
        duration_minutes=duration_minutes,
    )

    assignment = _provision_sso_break_glass_tile(
        ticket_id=ticket_id,
        requester_principal=requester_principal,
        target_account_id=target_account_id,
    )

    _schedule_revocation(
        ticket_id=ticket_id,
        assignment=assignment,
        target_account_id=target_account_id,
        duration_minutes=duration_minutes,
    )

    logger.info(
        "Vended access for %s to account %s for %s minutes",
        ticket_id,
        target_account_id,
        duration_minutes,
    )

    # Credentials are returned once, over TLS, to the ITSM layer for
    # immediate console federation — never persisted by this function.
    return {
        "statusCode": 200,
        "body": json.dumps(
            {
                "ticket_id": ticket_id,
                "expires_at": credentials["Expiration"].isoformat(),
                "access_key_id": credentials["AccessKeyId"],
                "secret_access_key": credentials["SecretAccessKey"],
                "session_token": credentials["SessionToken"],
                "sso_portal_available": assignment is not None,
            }
        ),
    }


def _verify_signature(body: str, signature: str) -> None:
    expected = hmac.new(
        WEBHOOK_SECRET.encode(), body.encode(), hashlib.sha256
    ).digest()
    expected_b64 = base64.b64encode(expected).decode()

    if not hmac.compare_digest(expected_b64, signature):
        raise InvalidWebhookSignature("ServiceNow webhook signature mismatch")


def _assert_ticket_approved(payload: dict) -> None:
    if payload.get("state") != "approved":
        raise UnapprovedTicket(f"Ticket {payload.get('ticket_id')} is not approved")


def _vend_temporary_credentials(
    *,
    ticket_id: str,
    requester_principal: str,
    target_account_id: str,
    target_role_name: str,
    duration_minutes: int,
) -> dict:
    """
    The core of the "killer metric": TicketID is passed as a session tag
    AND marked transitive, so it survives role chaining (broker role ->
    target role) and shows up on every subsequent CloudTrail record's
    userIdentity.sessionContext.sessionIssuer.
    """
    target_role_arn = f"arn:aws:iam::{target_account_id}:role/{target_role_name}"

    response = STS.assume_role(
        RoleArn=target_role_arn,
        RoleSessionName=f"breakglass-{ticket_id}"[:64],
        DurationSeconds=duration_minutes * 60,
        Tags=[
            {"Key": "TicketID", "Value": ticket_id},
            {"Key": "Requester", "Value": requester_principal},
            {"Key": "AccessReason", "Value": "break-glass"},
        ],
        TransitiveTagKeys=["TicketID", "AccessReason"],
    )

    return response["Credentials"]


def _provision_sso_break_glass_tile(
    *, ticket_id: str, requester_principal: str, target_account_id: str
) -> dict | None:
    """
    Native experience: instead of handing back raw keys, give the
    engineer a tile in the AWS access portal for the ticket's lifetime.
    This is optional — some orgs will prefer CLI-only access via the
    tagged credentials above. See the ABAC trade-off discussion for why
    this path uses Identity Store attributes rather than session tags.
    """
    try:
        user_id = _resolve_user_id(requester_principal)

        creation = SSO_ADMIN.create_account_assignment(
            InstanceArn=SSO_INSTANCE_ARN,
            TargetId=target_account_id,
            TargetType="AWS_ACCOUNT",
            PermissionSetArn=BREAK_GLASS_PERMISSION_SET_ARN,
            PrincipalType="USER",
            PrincipalId=user_id,
        )
        status = creation["AccountAssignmentCreationStatus"]
        return _wait_for_assignment(status["RequestId"])
    except ClientError as err:
        # Non-fatal: the tagged STS credentials above are still valid.
        # SSO provisioning is a UX nicety, not the source of truth.
        logger.warning("SSO account assignment failed for %s: %s", ticket_id, err)
        return None


def _resolve_user_id(requester_principal: str) -> str:
    """
    identitystore:GetUserId — resolves the ITSM requester (an email or
    corporate username carried in the webhook payload) to the Identity
    Center user id that CreateAccountAssignment expects. Kept as a
    direct lookup rather than a cached table: correctness here matters
    more than shaving one API call, and this only runs on approved,
    already-rate-limited tickets.
    """
    identity_store = boto3.client("identitystore")
    response = identity_store.get_user_id(
        IdentityStoreId=IDENTITY_STORE_ID,
        AlternateIdentifier={
            "UniqueAttribute": {
                "AttributePath": "userName",
                "AttributeValue": requester_principal,
            }
        },
    )
    return response["UserId"]


def _wait_for_assignment(request_id: str, timeout_seconds: int = 30) -> dict:
    """
    CreateAccountAssignment is asynchronous — AWS provisions the
    assignment in the background. Poll DescribeAccountAssignmentCreationStatus
    until it leaves IN_PROGRESS so the function only returns once the
    engineer's break-glass tile is actually usable, not just requested.
    A short timeout is intentional: if provisioning is still pending
    after 30s, fail loudly rather than hand back a tile that isn't live yet.
    """
    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        result = SSO_ADMIN.describe_account_assignment_creation_status(
            InstanceArn=SSO_INSTANCE_ARN,
            AccountAssignmentCreationRequestId=request_id,
        )["AccountAssignmentCreationStatus"]

        if result["Status"] != "IN_PROGRESS":
            if result["Status"] == "FAILED":
                raise RuntimeError(f"SSO assignment failed: {result.get('FailureReason')}")
            return result

        time.sleep(2)

    raise TimeoutError("SSO account assignment still pending after 30s")


def _schedule_revocation(
    *, ticket_id: str, assignment: dict | None, target_account_id: str, duration_minutes: int
) -> None:
    """
    Break-glass access should never silently outlive its ticket. This
    schedules a one-shot EventBridge Scheduler invocation of a small
    revoker Lambda that deletes the SSO account assignment. The STS
    session itself expires naturally at DurationSeconds; this only
    cleans up the standing SSO tile.
    """
    if assignment is None:
        return

    run_at = time.strftime(
        "%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() + duration_minutes * 60)
    )

    SCHEDULER.create_schedule(
        Name=f"revoke-{ticket_id}",
        ScheduleExpression=f"at({run_at})",
        FlexibleTimeWindow={"Mode": "OFF"},
        Target={
            "Arn": REVOKER_LAMBDA_ARN,
            "RoleArn": SCHEDULER_ROLE_ARN,
            "Input": json.dumps(
                {
                    "ticket_id": ticket_id,
                    "target_account_id": target_account_id,
                    "permission_set_arn": BREAK_GLASS_PERMISSION_SET_ARN,
                }
            ),
        },
        ActionAfterCompletion="DELETE",
    )
