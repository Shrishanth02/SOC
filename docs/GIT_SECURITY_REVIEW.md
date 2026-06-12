# Git Security Review

_Spectranox SOC · 2026-06-12_

## Finding
The repository tracked **`.env`** (DB password, `APP_KEY`, `JWT_SECRET`,
`CRON_SECRET` history, etc.) and had **no `.gitignore`**, so a routine
`git add .` would also have committed secrets, `*.bak` backups, runtime logs,
and session/evidence data.

**Severity:** High (secret exposure in version control).

## Changes applied (this task)
1. **Created `.gitignore`** covering:
   - Secrets/env: `.env`, `.env.*`, `*.env`
   - Backups: `*.bak`, `*.bak2`, `*.bak.sec`
   - Runtime/data: `storage/logs/`, `storage/cache/`, `storage/sessions/`,
     `storage/exports/`, `storage/evidence/`, `*.log`
   - Dependencies: `vendor/`
   - OS/editor noise: `.DS_Store`, `Thumbs.db`, `*.swp`
2. **`git rm --cached .env`** — removed `.env` from the git index. **The file
   remains on disk (629 bytes) and is fully functional** — only its *tracking*
   was removed.
3. **Did NOT modify or rotate any production secret** (per instruction).

### Verified
- `.env` is gitignored and **no longer tracked**; the live file is intact.
- `.env.bak.sec`, `*.bak`, and `storage/logs/*` are now ignored too.

## Risks
- **Residual exposure (not fixed here):** the secret values are still present in
  **prior git history/commits**. Untracking prevents *future* commits but does
  not erase history. **Recommended follow-up (separate, deliberate task):**
  rotate `APP_KEY`/`JWT_SECRET`/DB password and, if the repo is ever shared,
  purge history (`git filter-repo`/BFG). _Not done here — you instructed no
  secret rotation._ Risk is **low in practice** because this repo has **no
  remote** (local-only on the server) and the DB user is host-scoped.

## Impact Analysis
- **Application:** zero. `.env` is read from disk at runtime (`bootstrap.php`),
  unaffected by git tracking. App verified serving.
- **Deployment:** future deploys must ensure `.env` exists on the target (it is
  no longer in the repo) — standard practice; document in the deploy guide.

## Compatibility Report
- ✅ No code, schema, API, or workflow change. Fully backward compatible.

## Regression Risk Assessment
- **None.** Untracking a file does not alter its contents or how the app loads
  it. The only behavioral change is in *git*, not the running platform.

## Migration Notes
- No DB migration. The `.gitignore` is additive. On other environments, ensure
  `.env` is provisioned out-of-band (it won't arrive via git anymore).

## Rollback Procedure
- Re-track if ever needed (not recommended): `git add -f .env`.
- Remove the ignore rule: delete the `.env` lines from `.gitignore`.
- The live `.env` file was never touched, so there is nothing to restore.
