# RB-001: Elevated API 5xx Errors & Safe Release Rollback
Service: payments-api
Keywords: 502, 504, bad_gateway, upstream_timeout, checkout, retry_budget_exhausted, deploy, rollback, card-processor-gw

## §1 Symptoms & Triage
Elevated HTTP 502 or 504 responses on `/v2/checkout` typically follow a recent deployment or an upstream latency spike on `card-processor-gw`.
- Confirm whether `error_rate` rose within 15 minutes of a rollout tag (for example `deploy=v2.14.0`).
- Compare `upstream_timeout` latency and `retry_budget_exhausted` counts across affected regions (EU-West, AF-South).
- Check `card-processor-gw` status before rolling back if traffic dropped across all versions equally.

## §2 Immediate Mitigation
Restore checkout availability first before deep root-cause debugging.
- If the spike correlates with a new release, roll back to the previous stable revision and freeze further deploys until error rate stabilizes below 0.5%.
- Temporarily disable aggressive client retries when `retry_budget_exhausted` appears so the gateway does not amplify load.
- If the upstream processor is healthy, inspect recent timeout, connection keep-alive, or proxy config diffs introduced in the deploy.

## §3 Verification & Safety Checks
Do not mark the incident resolved until sustained recovery is confirmed across regions.
- Verify HTTP 502/504 rate stays under 0.5% for at least 10 consecutive minutes.
- Confirm p95 checkout latency returns within baseline SLA and synthetic test charges succeed end to end.
- Inspect payment idempotency metrics to confirm retried checkout requests did not create duplicate charges.

## §4 Escalation & Post-Incident Actions
Record deployment SHA, rollback timestamp, and impacted region window in the RCA draft.
- Escalate to the Payments Platform on-call lead if 5xx remains above 2% five minutes after rollback.
- Require canary gating with automated 5xx abort thresholds before re-promoting the reverted build.
