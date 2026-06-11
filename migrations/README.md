# Migrations

Numbered, additive SQL migrations applied **after** the idempotent
`schema.sql` by `cli/migrate.php`.

## How it works
1. `php cli/migrate.php` loads `schema.sql` (all `CREATE ... IF NOT EXISTS`).
2. It then ensures a `schema_migrations` table exists.
3. Each `migrations/NNNN_*.sql` not yet recorded is executed statement by
   statement. Statements failing with tolerable "already exists / duplicate
   column / duplicate key" errors are treated as success so re-runs are safe.
4. A file is recorded in `schema_migrations` only when it applies with no
   non-tolerable failures.

## Rules
- Migrations are **additive only**: add tables/columns/indexes. Never `DROP`
  or `RENAME` existing tables/columns in a forward migration — backward
  compatibility is mandatory (see `tasks.txt` Preserve-Existing rules).
- Put the rollback recipe in a comment header of each migration.
- Name files `NNNN_taskN_short_description.sql`, zero-padded, ascending.

## Applying
```bash
php cli/migrate.php
```
Idempotent — safe to run repeatedly and on every deploy.

## Index
| File | Task | Summary |
|------|------|---------|
| `0001_task1_auth_session_security.sql` | 1 | `auth_sessions`, `refresh_tokens`, `jwt_keys`, `login_history`, `webauthn_credentials`; additive `users` columns. |
