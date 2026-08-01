# Turning audit logs into an SRE backlog: measuring manual toil at scale

*How a "break glass" workflow, five AWS services, and one tag turn a gut feeling about operational toil into a number you can put on a slide.*

## The problem: toil you can't see, you can't kill

Ask any SRE leader at a large org how much time engineers spend on manual production interventions — restarting a stuck RDS instance, patching an EKS node group by hand, flipping a feature flag because the automation didn't cover the edge case — and you'll get a shrug, a survey result, or a number pulled from a retro. None of that holds up in a budget review, and none of it tells you which specific action to automate next.

At a 25,000-engineer scale, "we think manual toil is a problem" is not a strategy. What convinces a skeptical stakeholder is a query that returns an exact count of human-driven production actions, grouped by service, by team, by week — pulled straight from the same audit trail that already exists for compliance.

This article walks through an MVP architecture that does exactly that: it turns every "break glass" production access into a tagged, queryable event, without asking engineers to fill out a single extra form beyond the change ticket they already file.

## The core idea: make the ticket travel with the credentials

The trick isn't a new monitoring agent or a new dashboard. It's a single AWS primitive: **STS session tags**, marked **transitive**. When a ticket is approved, the credential broker asks AWS STS for temporary credentials tagged with the ticket ID — and tells STS to propagate that tag through every subsequent role chain. From that point on, every API call made with those credentials shows up in CloudTrail carrying the ticket ID in `userIdentity.sessionContext.sessionIssuer`.

That one tag is the difference between "we estimate manual toil at roughly X hours a month" and `SELECT eventname, COUNT(*) FROM toil_events WHERE ticketid IS NOT NULL GROUP BY eventname`.

## Architecture at a glance

The pipeline has five stages, shown above: ServiceNow as the system of record and approval engine, a Lambda-based credential vending machine as the broker, tagged break-glass access as the actual production touchpoint, an observability lake that ingests and reshapes the audit trail, and Athena/QuickSight as the analysis layer that turns raw events into an SRE backlog.

**ITSM layer.** ServiceNow (or Salesforce) owns the change record. Nothing in this architecture replaces the approval workflow your compliance team already trusts — it hooks into it. Once a change ticket is approved, ServiceNow fires an outbound webhook.

**Provisioning layer — the credential vending machine.** A small Lambda behind API Gateway receives the webhook, verifies its signature, and calls `sts:AssumeRole` on the target account's role. This is where the ticket ID becomes a session tag:

```python
response = sts_client.assume_role(
    RoleArn=target_role_arn,
    RoleSessionName=f"breakglass-{ticket_id}",
    DurationSeconds=duration_minutes * 60,
    Tags=[
        {"Key": "TicketID", "Value": ticket_id},
        {"Key": "AccessReason", "Value": "break-glass"},
    ],
    TransitiveTagKeys=["TicketID", "AccessReason"],
)
```

The same function optionally calls `sso-admin:CreateAccountAssignment` to provision a temporary tile in the IAM Identity Center access portal, so the engineer gets a normal console login instead of copy-pasting access keys — and a scheduled EventBridge job tears the assignment down when the ticket window closes. The full broker implementation, including signature verification and auto-revocation, is in the accompanying `lambda_function.py`.

**Native experience.** This step is what makes the workflow feel less like a workaround and more like a product. Engineers don't learn a new tool; they see a "Break Glass — CHG-12345" tile appear in the AWS access portal for exactly as long as the ticket is open, and it disappears on its own.

**Ingestion pipeline.** CloudTrail captures every API call made under the tagged session. Kinesis Data Firehose streams those records, a lightweight transform Lambda flattens the ticket tag into a top-level column, and Firehose's native data format conversion writes the result as partitioned Parquet in S3 — no separate Glue ETL job to babysit. The Terraform for this stage is in `infra/main.tf`.

**Analysis layer.** Athena queries the Parquet table directly. Because the schema already separates human-tagged events from automated ones, the query that matters most is almost embarrassingly simple:

```sql
SELECT eventsource, eventname, COUNT(*) AS intervention_count,
       COUNT(DISTINCT ticketid) AS distinct_tickets
FROM sre_toil_mvp.toil_events
WHERE ticketid IS NOT NULL
GROUP BY eventsource, eventname
ORDER BY intervention_count DESC;
```

Run weekly and pushed into QuickSight, this becomes a trend line: does the count of manual RDS restarts actually drop after the team ships the automation they promised in the last retro? Now there's a number attached to that claim. The full query set — including a per-engineer breakdown and a weekly toil trend — is in `analysis/queries.sql`.

## Key trade-offs worth debating in review

**Lambda vs. ECS for the broker.** The credential vending machine is invoked in bursts tied to approved tickets — nowhere near constant load, and every invocation is short (a handful of AWS API calls). Lambda's scale-to-zero pricing fits that shape far better than a standing ECS service, and there's no fleet to patch. The trade-off is cold-start latency on the first request after idle periods and a 15-minute execution ceiling, which is irrelevant here since the function does nothing but broker credentials and exit. ECS becomes the better choice only if the broker grows additional long-running responsibilities — for example, actively polling ticket state instead of reacting to a webhook.

**Dynamic session tags (STS) vs. Identity Store attributes (SSO ABAC).** Session tags are cheap, per-request, and require no schema change to the Identity Store — which is why they carry the ticket ID in this design. The limitation is that they only exist for the life of the session; they can't drive standing, attribute-based permission boundaries the way Identity Store custom attributes can under IAM Identity Center ABAC. If the goal shifts from *measuring* access to *shaping* fine-grained, standing permissions by attribute, ABAC on Identity Store attributes is the stronger tool — at the cost of provisioning overhead per user.

**Audit latency vs. retrospective toil analysis.** CloudTrail's own delivery latency (commonly cited around 15 minutes for management events) means this pipeline is not built for real-time alerting on break-glass usage — a separate CloudWatch/EventBridge path should own that. What this architecture is built for is retrospective analysis: weekly and monthly rollups that feed planning, not a live security dashboard. Conflating the two is the most common way MVPs like this get scope-creeped into something far more expensive than they need to be.

## Why this holds up in an interview

The architecture doesn't claim to eliminate manual intervention — it claims something narrower and more defensible: that manual intervention, once it happens, is now a first-class, queryable data point instead of an anecdote. That's the pitch a skeptical panel can poke at without finding a soft spot, because every number it produces traces back to CloudTrail, the same audit source security and compliance teams already rely on.

The next iteration is obvious from here: attach a rough time-cost per event type, and the SRE backlog stops being a list of frequent actions and starts being a ranked list of dollar figures.

---

*Companion code: `infra/main.tf` (Firehose/Glue/Athena), `cvm/lambda_function.py` (credential vending machine), `analysis/queries.sql` (toil analysis queries).*
