# Turning audit logs into an SRE backlog: measuring manual toil at scale

*A senior SRE's field notes on making "break glass" access provable, not estimated — and on using the same pipeline to prove a self-service platform is actually working.*

## Why I built this

Every SRE org I've worked in has the same conversation eventually: someone in a planning review says "we spend too much time on manual production work," a VP asks "how much, exactly," and the room goes quiet. What follows is usually a survey, a guess pulled from someone's memory of a bad sprint, or a number nobody can defend under a follow-up question.

At the scale a lot of us operate at — tens of thousands of engineers, hundreds of accounts — that gap between "we believe" and "we can prove" is expensive. It's the difference between getting headcount for an automation initiative and getting told to come back with data.

This is the architecture I'd actually propose: not because it's clever, but because it turns an existing, already-trusted audit trail into a metric nobody in security or compliance can argue with. If you're building a platform team's roadmap around reducing manual toil, this is the measurement layer underneath it.

## The core idea: make the ticket travel with the credentials

The trick isn't a new agent or a new dashboard. It's one AWS primitive, used deliberately: **STS session tags, marked transitive**. When a change ticket is approved, a broker asks STS for temporary credentials tagged with the ticket ID, and tells STS to propagate that tag through every role in the chain. From that point on, every API call made under those credentials shows up in CloudTrail carrying the ticket ID.

That single tag is the difference between "we estimate manual toil at roughly X hours a month" and:

```sql
SELECT eventname, COUNT(*) FROM toil_events WHERE ticketid IS NOT NULL GROUP BY eventname;
```

## Architecture: three accounts, on purpose

![Five-stage pipeline from ServiceNow to Athena and QuickSight](diagrams/pipeline_overview.png)

At the highest level, an approved ticket flows from ServiceNow through a broker, becomes a tagged session, gets captured by CloudTrail, and lands in a Parquet lake queried by Athena and QuickSight. The detail that actually matters for a security review is *where* each of those steps runs:

![Multi-account architecture across security, target, and log/data accounts](diagrams/multi_account.png)

- **Security account** — owns identity. The broker (API Gateway + Lambda) and IAM Identity Center live here. This account never touches a production resource; it only ever mints tagged credentials and assigns permission sets.
- **Target account** — owns the workload. This is where the assumed, tagged role actually calls RDS, EKS, or S3, and where CloudTrail records what happened.
- **Log / data account** — owns the evidence. CloudTrail's organization trail delivers here, cross-account, and nothing in this account can be reached from the target account. The Parquet lake, Athena, and QuickSight all live in an account that break-glass credentials from the target account cannot touch.

That isolation isn't decoration. It's the answer to the first question any security reviewer will ask: *can someone with break-glass access tamper with the data that's measuring their own access?* With this split, no — the log account has no trust relationship pointing back at the target account's break-glass role.

## What the broker actually does

"The Lambda calls AssumeRole" undersells it. Here's the real sequence, in order:

![Seven-step internal operation sequence of the credential vending machine](diagrams/cvm_operations.png)

1. **Verify the webhook** — HMAC signature check against a shared secret with ServiceNow. Nothing downstream runs on an unverified payload.
2. **Resolve identity** — `identitystore:GetUserId`, turning the requester's corporate username from the ticket into an Identity Center user ID.
3. **Assume a least-privilege broker role** — the Lambda's own execution role can only call the handful of `sso-admin` and `sts` actions it needs, nothing broader.
4. **Create the account assignment** — `sso-admin:CreateAccountAssignment`, granting the requester a *pre-provisioned* break-glass permission set for the target account. This is the actual grant.
5. **Poll for completion** — `sso-admin:DescribeAccountAssignmentCreationStatus`. The assignment is asynchronous; the function doesn't return success until it's confirmed live.
6. **Assume the target role with the transitive tag** — for teams that need CLI/API access rather than a console tile, a second `sts:AssumeRole` carries the `TicketID` tag into the target account directly.
7. **Schedule revocation** — a one-shot EventBridge Scheduler entry that deletes the SSO assignment when the ticket's window closes. Nothing here is designed to outlive its ticket.

One design choice worth being explicit about: step 4 reuses a permission set that security already reviewed and provisioned once, rather than building IAM policy from scratch per ticket (`CreatePermissionSet` + `PutInlinePolicy` + `ProvisionPermissionSet`). The dynamic path is more precise — you could scope it to the exact RDS instance ARN in the ticket — but it's slower, it leaves permission-set sprawl to clean up, and it widens the broker's own IAM footprint. For an MVP, and honestly for most orgs, reuse-and-assign is the right trade.

## The queries that turn this into a backlog

```sql
SELECT eventsource, eventname, COUNT(*) AS intervention_count,
       COUNT(DISTINCT ticketid) AS distinct_tickets
FROM sre_toil_mvp.toil_events
WHERE ticketid IS NOT NULL
GROUP BY eventsource, eventname
ORDER BY intervention_count DESC;
```

Run weekly into QuickSight, this becomes a trend line, not a snapshot. The full set — per-engineer breakdowns, weekly trends, and a toil score by owning team — is in the companion repo's `analysis/queries.sql`.

## Using this inside a self-service platform initiative

This is the part I actually care about, if your team is building a self-service platform for infrastructure delivery: **the break-glass count is your leading indicator of paved-road adoption, and it's the one metric that's hard to fake.**

Here's the loop:

1. **Baseline first.** Before you ship anything, run the toil queries for four to eight weeks and get a real distribution — by service, by team, by action. This is your pre-platform number, and you'll need it later to prove anything moved.
2. **Ship the self-service capability for the top offender.** If `rds:RebootDBInstance` and `rds:FailoverDBCluster` dominate the leaderboard, that's your first paved-road feature — a self-service failover workflow in your platform, not a Terraform module nobody discovers.
3. **Watch the same query, not a new one.** Don't build a separate "platform adoption" dashboard. The proof that your platform is working is that the *existing* toil query shows fewer `ticketid IS NOT NULL` events for that action, week over week, for the teams who adopted the self-service path.
4. **Segment by team to catch partial adoption.** A service-wide drop can hide teams who never moved off break-glass. Group by `useridentity.sessioncontext.sessionissuer.username` (mapped to owning team) so you can see which teams are still filing tickets for something your platform already automates — that's your next enablement push, not your next feature.
5. **Report the ratio, not just the count.** As your engineer headcount and ticket volume both grow, an absolute count of break-glass events is misleading. Track break-glass interventions per 100 deploys, or per team per month, so the metric survives organic growth.

The pitch to your platform team's stakeholders writes itself once you have two or three months of this: "here's the exact number of manual RDS interventions before the self-service failover workflow shipped, here's the number after, and here's the dollar figure if we hadn't." That's a fundamentally different conversation than "we think the platform is helping."

## Key trade-offs worth debating in review

**Lambda vs. ECS for the broker.** Invocations are bursty and short — a handful of AWS API calls per approved ticket. Lambda's scale-to-zero pricing fits that shape better than a standing ECS service, and there's no fleet to patch. ECS becomes the better choice only if the broker grows long-running responsibilities, like actively polling ticket state instead of reacting to a webhook.

**Dynamic session tags (STS) vs. Identity Store attributes (SSO ABAC).** Session tags are cheap and per-request, which is why they carry the ticket ID here. They don't survive past the session, though, so they can't drive standing, attribute-based permission boundaries the way Identity Store custom attributes can under ABAC. If the goal shifts from measuring access to shaping fine-grained standing permissions, ABAC is the stronger tool, at the cost of per-user provisioning overhead.

**Audit latency vs. retrospective analysis.** CloudTrail's own delivery latency (commonly cited around 15 minutes for management events) means this pipeline is not built for real-time alerting — a separate CloudWatch/EventBridge path should own that. This is a retrospective analysis system: weekly and monthly rollups that feed planning, not a live security dashboard. Conflating the two is the most common way this kind of MVP gets scope-creeped into something far more expensive than it needs to be.

## Where this breaks at real scale, and what I'd change

Being straight about the limits of the MVP as written:

- **Firehose and Glue schema drift.** At high write volume across many accounts, CloudTrail's JSON shape varies enough between services that a single flattened schema needs active ownership, not a one-time Terraform apply. Budget for a real schema registry process, not a static Glue table.
- **Identity Center API quotas.** `CreateAccountAssignment` and its describe/poll calls carry account-level rate limits. At 25,000 engineers with concentrated approval windows (think: incident response during a regional outage), the broker needs backoff and possibly a queue in front of it — not a bare synchronous Lambda.
- **Multi-region CloudTrail aggregation.** This design assumes a single organization trail. Real multi-region estates need to reason about trail delivery latency and dedup across regions before the toil numbers are trustworthy.
- **Cost at scale.** Firehose, Glue conversion, and S3 storage are all linear in event volume — and CloudTrail management events across 25,000 engineers is not small. This is worth modeling explicitly before presenting the architecture as production-ready, not just MVP-ready.

None of this invalidates the approach — it's exactly the kind of "here's what changes at ten times the scale" thinking that separates a working MVP from a design a staff engineer would actually sign off on.

---

*Companion repository: `infra/main.tf` (Firehose/Glue/Athena), `cvm/lambda_function.py` (credential vending machine), `analysis/queries.sql` (toil analysis queries), `diagrams/` (architecture visuals).*
