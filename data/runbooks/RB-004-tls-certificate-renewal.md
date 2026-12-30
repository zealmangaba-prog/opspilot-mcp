# RB-004: Ingress TLS Certificate Expiry & Renewal Failure
Service: edge-gateway
Keywords: tls, certificate, expiry, cert-manager, dns-01, dns01, route53_access_denied, wildcard, api-eu.example.internal, renewal

## §1 Symptoms & Triage
Alerts for `tls_expiry_soon` (under 48 hours remaining) paired with `cert_manager_challenge_failed` require immediate action before clients experience handshake failures.
- Inspect the failing Certificate, CertificateRequest, Order, and Challenge resources in `cert-manager`.
- Confirm the solver error (for example `solver=dns01 err=route53_access_denied`), indicating missing IAM permissions or expired workload identity credentials.
- Check whether other wildcard certificates share the same DNS issuer or IAM role.

## §2 Immediate Mitigation
Restore automated DNS-01 validation cleanly without bypassing TLS verification.
- Verify and restore the IAM policy allowing `route53:ChangeResourceRecordSets` and `route53:ListResourceRecordSets` for the target hosted zone.
- Trigger a controlled `cert-manager` renewal retry once permissions propagate, and confirm TXT challenge records appear and resolve publicly.
- If IAM repair is blocked beyond 12 hours to expiry, follow the break-glass CA issuance workflow to install a verified certificate manually into the ingress secret.

## §3 Verification & Safety Checks
Confirm live traffic serves the renewed certificate chain across all ingress nodes.
- Run a TLS handshake check against `api-eu.example.internal` confirming valid `NotAfter` date (>30 days out) and complete intermediate chain.
- Verify `cert-manager` reports `Ready=True` and alert monitors clear `tls_expiry_soon`.
- Confirm no temporary credentials or private keys were written to ticket notes or logs.

## §4 Escalation & Post-Incident Actions
Record IAM policy change reference, issuer status, and certificate expiry delta in the RCA draft.
- Escalate to Security/Cloud IAM on-call if DNS-01 role access requires emergency approval.
- Add a 21-day renewal-failure alert separate from the 48-hour expiry alarm so IAM drift is caught earlier.
