# Spectranox — Security Findings Report (Phase 6)

**Date:** 2026-06-15
**Scope:** the platform's own security posture (application + deployment), **not** its
detection content. Severity per impact x exploitability.
**Standard:** evidence-only; each finding cites source/config/git/DB. No estimates.
**Companion:** `docs/SECURITY_REVIEW_FINAL.md`, `docs/SECURITY_COVERAGE_REPORT.md`,
`docs/GIT_SECURITY_REVIEW.md`.

---

## 1. Posture summary

**Overall: STRONG application security, with one HIGH deployment/hygiene item open.**
The codebase consistently applies defence-in-depth (Argon2id, AES-256-GCM, CSRF,
SSRF guard, strict tenant isolation, HMAC-chained audit, parameterised queries,
WebAuthn). The principal open risk is **historical secret exposure in git** plus a
small set of operational/hardening gaps.

| Severity | Open | Fixed/Closed |
|----------|------|--------------|
| Critical | 0 | 0 |
| High | 1 | 1 (sensor API key rotation) |
| Medium | 1 | 0 |
| Low | 4 | 2 |
| Informational | 2 | — |

---

## 2. Findings

### F-SEC-01 — Secrets present in git history (HIGH, OPEN)
- **Evidence:** `git log --all -- .env` shows `.env` committed at `0683805`
  ("baseline"); later untracked at `a7c10f0` with the explicit note *"no secret
  rotation"*. `.env` is now correctly gitignored (`.gitignore` lines 2–3) and **not
  tracked** (`git ls-files --error-unmatch .env` → no match).
- **Impact:** `APP_KEY`, `JWT_SECRET`, DB password and any provider secrets that
  were in `.env` at `0683805` remain retrievable from history.
- **Exploitability:** anyone with repository/history access can recover them.
- **Recommended action (requires approval — destructive to history):**
  1. **Rotate** `APP_KEY`, `JWT_SECRET`, DB password, and any provider keys.
  2. **Purge** `.env` from history (`git filter-repo`/BFG) and force-update remotes.
- **Status:** OPEN. (The exposed **sensor ingest API key** was already rotated in a
  prior phase — old `f61be8e6` revoked, new key minted/verified — so that one secret
  is contained; the rest are not.)

### F-SEC-02 — Background worker / cron not scheduled (MEDIUM, OPEN)
- **Evidence:** `docs/CRON_VERIFICATION_REPORT.md` and `docs/OPERATIONAL_STATUS.md`
  record that the per-minute worker (`cron.php` draining `job_queue`) is not added on
  the host. `job_queue` table exists; the runner is present.
- **Impact:** correlation/UEBA recompute, playbook execution, intel-feed refresh and
  queued notifications **lag or stall**; this weakens timely detection/response.
- **Exploitability:** N/A (availability/timeliness, not a direct attack vector).
- **Recommended action:** schedule `cron.php` (per-minute) in hPanel and monitor
  queue depth. **Status:** OPEN.

### F-SEC-03 — Orphan test playbooks in a live tenant (LOW, OPEN)
- **Evidence (live DB):** `playbooks` contains **2** rows named `__approval_smoke__`
  (`enabled=1`, tenant `01KTXBZXQ3Y5VAMZBFEZDXD40G`) alongside the 4 builtin
  playbooks. These are approval-gate smoke-test artifacts.
- **Impact:** clutter and a small risk of unexpected automation in a tenant context.
- **Recommended action (requires approval — data deletion):**
  `DELETE FROM playbooks WHERE name='__approval_smoke__'`. **Status:** OPEN.

### F-SEC-04 — Audit-log UI controls not fully wired (LOW, OPEN)
- **Evidence:** `views/admin/audit.php` references chain-verify (`?verify=1`),
  free-text search (`?q=`), CSV export and outcome filtering, but the corresponding
  branches are **not present** in `api/v1/admin.php` (NOT VERIFIED as implemented).
- **Impact:** auditors cannot self-serve chain verification/search/export from the UI;
  integrity verification must be run via `core/Audit::verifyChain()` directly.
- **Recommended action:** implement the missing endpoints or remove the dead UI
  controls. **Status:** OPEN. (The underlying append-only HMAC chain itself is intact.)

### F-SEC-05 — DoS alerts do not auto-escalate to a case (LOW→MEDIUM, OPEN)
- **Evidence:** the auto-triage playbook opens a case for **CRITICAL** alerts only;
  `web_dos.yml` is level **high**, so sustained DoS does not auto-open a case.
- **Impact:** availability incidents may sit in the alert queue without an incident
  record/SLA clock. See `docs/DOS_ASSESSMENT_REPORT.md` finding F-1.
- **Recommended action:** add a playbook trigger for `abuse.dos_severe` (case +
  gated `block_ip`). **Status:** OPEN.

### F-SEC-06 — Partial report templates (LOW, OPEN)
- **Evidence:** `api/v1/reports.php` / `modules/Reports/Generator.php` fully implement
  `exec_summary` and `compliance`; `incident`, `threat_brief`, `ueba` and
  `mitre_coverage` are referenced but return stub/partial output. Recent-reports list
  returns empty (no persistence).
- **Impact:** users selecting a partial template get incomplete output.
- **Recommended action:** complete or hide the partial templates. **Status:** OPEN.

### F-SEC-07 — AI Copilot disabled (no provider key) (INFORMATIONAL)
- **Evidence:** `core/AI.php` requires an LLM provider key; on this install it is
  unset, so `/ai/*` endpoints no-op/disable gracefully. `ai_usage` table exists.
- **Impact:** AI features unavailable; **no security risk** (fails closed). To enable,
  configure the key and govern prompt content per data policy. **Status:** by design.

### F-SEC-08 — Edge absorbs volumetric floods (INFORMATIONAL / architectural)
- **Evidence:** see `docs/DOS_ASSESSMENT_REPORT.md` F-2. The L7 sensor cannot see
  traffic the edge/CDN mitigates before PHP executes.
- **Impact:** reduced volumetric *visibility* (availability is protected by the edge).
- **Recommended action:** forward edge/WAF logs via Integrations for visibility.
  **Status:** by design.

---

## 3. Verified security strengths (controls confirmed in source)

| Control | Implementation (evidence) |
|---------|---------------------------|
| Password storage | Argon2id (`core/Crypto::hashPassword`). |
| Data-at-rest / key encryption | AES-256-GCM (`core/Crypto::encrypt`); API keys stored encrypted + Argon2id secret hash. |
| CSRF | Token (`x-csrf-token`) enforced on all state-changing endpoints (`core/Csrf`). |
| SSRF | Outbound feed/enrichment URLs validated; private/reserved/loopback blocked (`core/Ssrf`). |
| Multi-tenant isolation | Every operational query tenant-scoped; cross-tenant limited to `super_admin`. |
| Audit integrity | Append-only `audit_log` with HMAC signature chain (`core/Audit::verifyChain`). |
| Strong auth | WebAuthn/passkeys, rotating refresh tokens, login-risk scoring (`core/WebAuthn`, `RefreshToken`, `RiskEngine`). |
| SQL injection | Parameterised statements throughout (`core/DB`); KQL-lite hunt parser uses a column allow-list. |
| RBAC | 9 roles, server-side `Auth::require()` capability checks (not UI-only). |
| Transport security headers | HSTS, X-Content-Type-Options, X-Frame-Options DENY, CSP, Referrer-Policy, Permissions-Policy (`config/bootstrap.php`). |

---

## 4. Prioritised remediation (open items)

| Priority | Finding | Action | Approval needed |
|----------|---------|--------|-----------------|
| 1 | F-SEC-01 | Rotate secrets + purge `.env` from git history. | Yes (history rewrite). |
| 2 | F-SEC-02 | Schedule the per-minute worker cron. | No (config). |
| 3 | F-SEC-03 | Delete the 2 `__approval_smoke__` playbooks. | Yes (data deletion). |
| 4 | F-SEC-05 | Add DoS→case/block playbook trigger. | No. |
| 5 | F-SEC-04 | Wire or remove audit UI controls. | No. |
| 6 | F-SEC-06 | Complete or hide partial report templates. | No. |

*All findings verified from source, configuration, git history and the live database on 2026-06-15.*
