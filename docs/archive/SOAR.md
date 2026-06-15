# SOAR Enterprise (Task 9)

Visual playbook automation built on the existing DAG engine. Adds the full
roadmap response-action set, Jira/ServiceNow ticketing, and a visual builder.
Backward compatible — existing playbooks, the engine, and the alert trigger are
unchanged.

## Visual playbook builder

`/playbooks` → **New playbook** / **Edit** opens a builder panel:
- name, description, enabled toggle;
- trigger: `manual` or `on alert` with a severity filter;
- steps: add actions from the catalog palette, fill declared inputs (with
  `${alert.…}` interpolation hints), reorder (▲/▼), toggle *stop-on-failure*,
  remove;
- Save → `POST /api/v1/playbooks` (create) or `PUT /api/v1/playbooks/{id}`
  (update). The builder emits the same `graph_json` the engine already executes,
  so no engine change was needed.

The palette is driven by `Actions::catalog()` (`GET /api/v1/playbooks/catalog`),
which is derived from the implemented `a_*` methods so it can't drift.

## Actions

| Category | Actions |
|----------|---------|
| enrichment | enrich_ip, enrich_hash, enrich_url |
| ai | ai_summarize, ai_triage |
| response | block_ip, unblock_ip, **isolate_endpoint**, kill_process, **quarantine_file**, **disable_user** |
| ticketing | **create_ticket** (Jira / ServiceNow) |
| notification | notify_slack, notify_teams, notify_email, notify_webhook |
| case | open_case, close_alert, add_ioc |

New in Task 9 (bold above):
- **isolate_endpoint** — queues an `isolate` agent command (alias of isolate_host).
- **quarantine_file** — queues a `quarantine_file` agent command.
- **disable_user** — disables the account in the platform's user store
  (tenant-scoped, audited).
- **create_ticket** — opens a Jira issue or ServiceNow incident.

## Ticketing connectors

- `Modules\Ticketing\Jira` — Jira Cloud REST v3 (`/rest/api/3/issue`, ADF
  description). Config: `base`, `email`, `api_token`, `project_key`.
- `Modules\Ticketing\ServiceNow` — Table API (`/api/now/table/incident`).
  Config: `instance`, `user`, `password`, `table`. Severity → impact/urgency.

Credentials are passed per action via the step `config` input (so multiple
instances coexist) — e.g.:
```json
{ "action":"create_ticket", "input": {
  "system":"jira",
  "config": { "base":"https://x.atlassian.net", "email":"a@b.c", "api_token":"…", "project_key":"SEC" },
  "summary":"${alert.title}", "description":"${steps.s1.output.text}" } }
```

## API

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/api/v1/playbooks` | list playbooks + recent runs |
| GET | `/api/v1/playbooks/catalog` | action palette |
| POST | `/api/v1/playbooks` | create |
| GET | `/api/v1/playbooks/{id}` | fetch one (for the editor) |
| PUT | `/api/v1/playbooks/{id}` | update graph/trigger/meta |
| POST | `/api/v1/playbooks/{id}/toggle` | enable/disable |
| DELETE | `/api/v1/playbooks/{id}` | delete |
| POST | `/api/v1/playbooks/{id}/run` | run now |

## Tests
`php tests/run.php Task9Soar` — action catalog integrity (every entry maps to a
real method) and the Jira/ServiceNow payload builders. No DB migration.
