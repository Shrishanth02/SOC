# Spectranox API Reference

Base URL: `https://<your-host>/api/v1`

## Authentication

Two auth methods are supported:

### 1. API key (for ingestion + agents)
```
X-API-Key: <prefix>.<secret>
```
Issue keys at `/admin/api-keys`.

### 2. JWT bearer (for SDKs / CLI)
```
Authorization: Bearer <jwt>
```
Obtain by `POST /api/auth?action=jwt` while in an authenticated browser session,
or by trading a refresh token at `/api/auth?action=refresh`.

Web UI uses session cookies. All state-changing requests must include
`X-CSRF-Token` (matching the meta tag on the page).

## Common conventions

- All payloads JSON.
- All IDs are 26-character ULIDs.
- Times in RFC3339 UTC.
- Errors: `{ "error": "<code>", "detail": "<optional>" }`.

---

## Events

### POST /events
Ingest a single event.

```json
{
  "occurred_at": "2026-05-25T10:30:15Z",
  "source": "my_app",
  "category": "web",
  "action": "login_failed",
  "outcome": "failure",
  "severity": "MEDIUM",
  "src_ip": "203.0.113.42",
  "user_name": "alice",
  "http_method": "POST",
  "http_url": "/login",
  "http_status": 401,
  "user_agent": "Mozilla/5.0…",
  "message": "Bad password",
  "raw": { "any": "additional", "fields": "here" }
}
```

Response:
```json
{ "accepted": 1, "alerts_generated": 0, "errors": [] }
```

### POST /events/batch
```json
{ "events": [ {…}, {…}, … ] }   // up to 1000 events per call
```

---

## Alerts

| Method | Path | Purpose |
|--|--|--|
| GET  | `/alerts?status=open&severity=HIGH&q=foo` | List with counts |
| GET  | `/alerts/{id}`                            | Single alert |
| PATCH| `/alerts/{id}`                            | Update fields (status, assignee, notes) |
| POST | `/alerts/{id}/close`                      | Close with reason |

---

## Cases

| Method | Path | Purpose |
|--|--|--|
| GET   | `/cases` | List with metrics |
| POST  | `/cases` | Create |
| GET   | `/cases/{id}` | With notes, evidence, alerts |
| PATCH | `/cases/{id}` | Update |
| POST  | `/cases/{id}/notes` | Add note (`{body, visibility}`) |
| POST  | `/cases/{id}/evidence` | Multipart file upload |
| POST  | `/cases/{id}/attach` | `{alert_id}` |

---

## Detections (Sigma rules)

| Method | Path | Purpose |
|--|--|--|
| GET  | `/detections` | List |
| POST | `/detections` | Create (`{rule_yaml, status}`) |
| PUT  | `/detections/{id}` | Update YAML |
| POST | `/detections/{id}/test?hours=24` | Backtest on recent events |
| POST | `/detections/{id}/promote` | Move to production |

---

## IOCs

| Method | Path | Purpose |
|--|--|--|
| GET  | `/iocs?kind=ip&q=1.2`  | List |
| POST | `/iocs`                | Add one |
| POST | `/iocs/bulk`           | Bulk import (`{iocs:[…], source}`) |
| DELETE | `/iocs/{id}`         | Remove |

---

## Threat Intel

```
GET /intel/lookup?type=ip&value=1.2.3.4
GET /intel/lookup?type=sha256&value=abc…
GET /intel/lookup?type=url&value=https://…
POST /intel/feeds/{id}/run
```

---

## Playbooks (SOAR)

| Method | Path | Purpose |
|--|--|--|
| GET  | `/playbooks` | List + recent runs |
| POST | `/playbooks` | Create (`{name, trigger, graph, enabled}`) |
| POST | `/playbooks/{id}/run` | Manual trigger with context |

### Built-in actions

- `enrich_ip`, `enrich_hash`, `enrich_url`
- `ai_summarize`, `ai_triage`
- `block_ip`, `unblock_ip`, `isolate_host`, `kill_process`
- `notify_slack`, `notify_teams`, `notify_email`, `notify_webhook`
- `open_case`, `close_alert`, `add_ioc`

### Step template variables

`${alert.title}`, `${alert.entities.ips.0}`, `${steps.<id>.output.<field>}`, etc.

---

## Threat Hunt

```
POST /hunt    { "query": "severity:CRITICAL src_ip:1.2.3.4 \"credential\"" }
GET  /hunt/stream?last_id=0    # Server-Sent Events of new events
```

Query DSL: `field:value`, quoted phrases, AND/OR/NOT, `*` wildcards.

---

## Agents

| Method | Path | Purpose |
|--|--|--|
| POST | `/agent/register`  | Register a new asset |
| POST | `/agent/heartbeat` | Heartbeat + pulls pending commands |
| POST | `/agent/telemetry` | Push events from endpoint |
| POST | `/agent/commands/{id}/result` | Submit command result |

---

## AI

| Method | Path | Body |
|--|--|--|
| POST | `/ai/summarize`     | `{alert_id}` |
| POST | `/ai/hunt`          | `{question}` → hunt query string |
| POST | `/ai/explain`       | `{text}` |
| POST | `/ai/generate-rule` | `{description}` → Sigma YAML |

All AI requests pass through a PII redactor before leaving the box.

---

## Admin

| Method | Path | Capability |
|--|--|--|
| GET  | `/admin/audit`        | `admin.audit.read` |
| GET  | `/admin/users`        | `admin.users` |
| POST | `/admin/users`        | `admin.users` |
| GET  | `/admin/api-keys`     | `admin.api_keys` |
| POST | `/admin/api-keys`     | `admin.api_keys` |

---

## Rate limits

- Ingestion (`/events*`): 6000 req/min per API key.
- Login: 10 per 5 min per IP+user.
- Dashboard/UI: untimed within session, but SSE streams cap at ~50s windows.

---

## Webhooks (incoming)

You can POST events from third parties (Cloudflare, AWS, Sentry, etc.) directly to `/events`. They must include `X-API-Key` and JSON.
