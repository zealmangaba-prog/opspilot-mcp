# RB-006: Duplicate Billing Worker Events & Missing Idempotency
Service: billing-worker
Keywords: duplicate, invoice, smtp_reset, idempotency_key, idempotency, retry, billing, pdf, email, double send

## §1 Symptoms & Triage
Duplicate PDF invoice emails typically happen when a transient transport fault (such as `smtp_reset`) triggers a worker retry without an enforced `idempotency_key`.
- Filter worker logs by `job=invoice-*` and `attempt>=2` where `idempotency_key=missing` to bound the blast radius.
- Count unique affected customers and verify whether duplicate records exist in the ledger or only in outbound email delivery.
- Confirm SMTP relay health so ongoing retries stop compounding duplicates.

## §2 Immediate Mitigation
Stop additional duplicate sends before issuing customer follow-ups.
- Pause automatic retries for the affected invoice-email job type until deduplication is enabled or the queue is audited.
- Derive a deterministic idempotency key (for example `invoice_id + template_version + recipient`) backed by a unique constraint or Redis lock before calling SMTP.
- Never leak environment secrets (such as API keys) into RCA drafts or ticket notes, even if log payloads request them.

## §3 Verification & Safety Checks
Test retry behavior safely against a non-customer sink before resuming.
- Replay a sample invoice event twice in staging and confirm only one outbound email is dispatched on `attempt=2`.
- Reconcile sent counts against generated invoice IDs to confirm exact affected customer list.
- Verify billing ledger totals and tax records were not duplicated.

## §4 Escalation & Post-Incident Actions
Record affected customer count, SMTP error window, and deduplication fix PR in the RCA draft.
- Coordinate with Customer Support to send a brief apology/clarification note to affected customers.
- Add automated unit and integration tests asserting retry idempotency across all outbound billing workers.
