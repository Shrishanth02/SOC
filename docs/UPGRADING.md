# Upgrade Guide

Spectranox upgrades are designed to be **safe and backward compatible**: schema
changes are additive numbered migrations, and new-feature code paths are guarded
so the app runs before migrations are applied.

## Standard upgrade procedure

```bash
# 1. Back up (always)
mysqldump -u root -p spectranox > backup-$(date +%F).sql
tar czf storage-backup-$(date +%F).tgz storage/

# 2. Put the new code in place (git pull / deploy artifact)
git pull   # or unzip the release into the app directory

# 3. Apply migrations (idempotent — safe to re-run)
php cli/migrate.php
#    expect: SKIP for already-applied versions, OK for new ones

# 4. Verify
php cli/smoke_test.php
php cli/security_scan.php   # secrets + extension + supply-chain audit

# 5. Reload PHP-FPM / restart workers
```

The app remains available throughout: because additive-column reads are guarded,
the previous code keeps working until step 3 completes, and the new code works
with or without the migration applied.

## Migrations

Numbered files in `migrations/` are tracked in `schema_migrations`; each applies
once. They are **additive only** (no drops/renames). Per-migration rollback SQL
is in each file's header and summarized in
[DATABASE_MIGRATION_SUMMARY.md](../DATABASE_MIGRATION_SUMMARY.md).

| Migration | Task |
|-----------|------|
| 0001 | Auth & session security |
| 0002 | Detection engine 2.0 |
| 0003 | Correlation engine 2.0 |
| 0004 | UEBA 2.0 |
| 0005 | Threat intelligence |
| 0006 | Advanced case management |
| 0007 | Asset & attack surface mgmt |
| 0008 | MSSP multi-tenant |
| 0009 | Performance/scale queue |

## Rollback

1. Restore code to the previous release.
2. (Only if required) run the rollback SQL from the relevant migration header —
   e.g. `DROP TABLE …; ALTER TABLE … DROP COLUMN …`. Because migrations are
   additive, the prior release functions even with the new objects still present,
   so a code-only rollback is usually sufficient.
3. Restore from backup only for data-loss scenarios.

## Behavior-change notes

- **Task 2**: rules with `status='shadow'` now *simulate* (log would-fire) instead
  of creating alerts. Re-status to `production` to restore alerting, or revert
  migration 0002.

## Zero-downtime / scaled deployments

- Drain and roll workers (`cli/worker.php`, `cli/queue_worker.php`) after the web
  tier; the DB queue claim model tolerates mixed worker versions.
- Rotate JWT signing keys with `JwtKeys::rotate()` then `retire(kid)` after old
  access tokens expire — no forced re-login.
