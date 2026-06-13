# Spectranox — Final Security Review (Verified 2026-06-13)

Scope: the platform's own security posture (not its detection content). Severity per impact × likelihood.

## 🔴 Critical
- **None in application code.**
- **`.env` present in git history (commit 0683805).** If the repo is ever pushed publicly, DB creds / API keys leak. **Action:** purge history (filter-repo/BFG) **and rotate all secrets** before any public push. (Working tree `.env` is correctly gitignored.)

## 🟠 High
- **Development sensor API key was shared in plaintext during the engagement.** **Action:** rotate the web-sensor API key; treat the old value as compromised.
- **Worker cron not guaranteed scheduled.** If unscheduled, correlation/UEBA/intel/ASM/**retention** never run — tables grow unbounded and analytics go stale. **Action:** schedule the 1-minute worker; monitor `worker.log`.

## 🟡 Medium
- **Outbound worker fetches** (intel feeds, ASM cert TLS, enrichment) are SSRF-guarded (`core/Ssrf::guardedCurl`, `Ssrf::isPrivateIp`) and worker-only — verified. Keep feed URLs operator-controlled.
- **AI copilot** sends data to Anthropic; `AI_REDACT_PII=true` by default and per-tenant USD budget enforced. Confirm redaction stays on in production.
- **Multi-tenant isolation** relies on `tenant_id` scoping + `super_admin`-only fleet/MSSP/switch-tenant. Verified in fleet.php/mssp.php/admin.php; keep RBAC capability matrix authoritative.

## 🔵 Low
- `EntityRisk` uses `entities LIKE '%key%'` — purely internal scoring; no injection vector (parameterized), but broad-match could mis-attribute on substring collisions. Cosmetic accuracy, not a vuln.
- Error pages (404/500) included directly; ensure `display_errors=Off` in production so stack traces don't leak.
- Sensor `detect` vs `block` mode: ship in `detect` first, promote to `block` after FP validation to avoid self-DoS.

## ⚪ Informational
- RBAC: 9 roles + fine-grained capabilities (`core/Auth.php`); MFA + WebAuthn; refresh-token rotation w/ reuse detection; GeoIP + impossible-travel risk-based auth; session hijack detection — all pre-existing and verified.
- Zero-Trust `TrustScore` penalizes non-MFA and risky logins; privileged accounts held to a stricter step-up bar.
- SOAR destructive actions (isolate/kill/disable/block) support **human approval gates** (`requires_approval`) — defense against automation abuse.
- Ingestion is API-key authenticated + rate-limited + per-tenant quota-enforced (`events.php`/`integrations.php`).
- SSRF protection, secret scanner, OWASP hardening attested in `docs/SECURITY-HARDENING.md` (Task 16 baseline).

## Verdict
No critical/high issues in **code**. The two highest-priority items are **operational hygiene** (purge `.env`
history + rotate secrets; guarantee the worker cron). Address those before go-live.
