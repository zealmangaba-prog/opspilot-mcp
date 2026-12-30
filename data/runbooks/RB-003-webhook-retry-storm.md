# RB-003: Outbound Webhook Retry Storm & Queue Backlog
Service: webhook-dispatcher
Keywords: webhook, retry storm, queue_depth, consumer_lag_sec, 429, worker_saturation, partner_delivery_failed, backlog, dlq

## §1 Symptoms & Triage
A sharp climb in `queue_depth` and `consumer_lag_sec` alongside `HTTP 429` or timeouts from specific partner endpoints points to a retry storm starving healthy tenants.
- Group `partner_delivery_failed` logs by tenant and HTTP status code to isolate noisy destinations.
- Check `worker_saturation` CPU percentage and retry attempt distribution (`retry=5`).
- Confirm whether internal database or broker latency is secondary to slow outbound sockets.

## §2 Immediate Mitigation
Contain failing tenants so healthy webhook deliveries recover promptly.
- Activate per-tenant circuit breaking or rate limiting for partners repeatedly returning `HTTP 429` or timing out.
- Route exhausted retries (`retry >= 5`) into a tenant-scoped dead-letter queue (DLQ) with exponential backoff plus jitter instead of blocking the shared hot queue.
- Scale dispatcher worker concurrency cautiously only after confirming downstream partner endpoints are not being further flooded.

## §3 Verification & Safety Checks
Monitor queue drain rate before lifting tenant circuit breakers.
- Verify healthy-tenant `consumer_lag_sec` drops below 30 seconds and `worker_saturation` CPU falls below 70%.
- Confirm failed deliveries are preserved in the DLQ for controlled replay once the partner clears its 429 window.
- Spot-check event ordering expectations for tenants receiving replayed webhooks.

## §4 Escalation & Post-Incident Actions
Document affected tenants, peak `queue_depth`, and DLQ replay plan in the RCA draft.
- Notify enterprise account managers for impacted tenants (for example `acme-retail`) before replaying queued events.
- Enforce isolated fair-share tenant queues and `Retry-After` header compliance in the dispatcher.
