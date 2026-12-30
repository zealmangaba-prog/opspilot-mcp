# RB-002: PostgreSQL Connection Pool Exhaustion
Service: orders-service
Keywords: postgresql, pgbouncer, pooltimeout, db_acquire_failed, connection pool, active, waiting, long_running_query, orders-primary

## §1 Symptoms & Triage
`PoolTimeout` and `db_acquire_failed` errors indicate application pods are waiting longer than the acquire timeout for a free PgBouncer connection.
- Check `active` vs `max` and `waiting` counts on the `orders-primary` pool.
- Inspect `pg_stat_activity` for `long_running_query` sessions (such as `SELECT_pending_shipments`) or idle-in-transaction connections.
- Determine whether a scheduled batch sync or unindexed query suddenly increased query hold times.

## §2 Immediate Mitigation
Relieve pool pressure without overwhelming the primary PostgreSQL instance.
- Pause or throttle the peak fulfillment batch job if it is holding connections longer than 10 seconds per query.
- Terminate runaway read-only queries exceeding the safety threshold after confirming they are not migration or ledger-write tasks.
- Only raise PgBouncer `default_pool_size` modestly after checking primary DB CPU and RAM headroom; do not raise pool limits blindly above DB capacity.

## §3 Verification & Safety Checks
Confirm the backlog drains cleanly before resuming full batch concurrency.
- Verify `waiting` connections drop to 0 and order creation p95 latency returns below 250ms for 10 minutes.
- Ensure `statement_timeout` and `idle_in_transaction_session_timeout` remain enabled to guard against future leaks.
- Confirm queued fulfillment records continue syncing cleanly with no dropped orders.

## §4 Escalation & Post-Incident Actions
Capture the offending SQL fingerprint and pool metrics in the RCA draft.
- Route persistent query latency issues to the Data Engineering on-call owner for index or read-replica tuning.
- Isolate batch fulfillment workers onto a dedicated lower-priority pool separate from checkout/order OLTP traffic.
