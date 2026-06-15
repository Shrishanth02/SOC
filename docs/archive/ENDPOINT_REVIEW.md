# Endpoint (EDR) Review (Task 7)

_Spectranox SOC · 2026-06-12_

## What this module is
`views/endpoints.php` lists hosts running the Spectranox **EDR agent**
(`agents/endpoint/`) — distinct from the web/WAF sensor. From here an analyst can
isolate a host, release isolation, collect forensic artifacts, and queue
commands. Data source: `GET /api/v1/assets` (assets/agents table, tenant-scoped).

## Current state (live)
- The page renders five KPI cards (online / stale / isolated / offline / total)
  and a filterable table (OS, status, hostname/IP search).
- **No agents are currently registered**, so all counts are 0 and the table
  shows the empty state. This is **expected** — no EDR agent has been deployed to
  a host yet (the only live sensor is the web/WAF sensor on jobifypl.pl).

## Stale-agent finding — classification
The platform-health note flagged "stale endpoint agents." Status is derived from
`last_seen`:
- `online` — checked in recently
- `stale` — agent registered but missed recent check-ins (heartbeat gap)
- `offline` — long silent
- `isolated` — network-contained by responder action

**Classification:** with zero agents installed this is a **data/onboarding
state**, not a code defect. Stale status correctly reflects an agent that
registered once and stopped checking in. Once agents are deployed and a cron/
heartbeat cadence is running, statuses transition normally.

## Empty-state guidance — already present (no change required)
The view already ships strong guidance:
- Top banner explaining EDR agent vs. web sensor.
- Table empty state: "No endpoints yet… appear here once the EDR agent is
  installed," with a **"How to add an endpoint →"** action.
- `installerLink()` walks through: create API key → deploy agent → it registers.
- `cmd()` informs the analyst that queued commands wait for the agent's next
  check-in when no agent is installed.

## How it works / processing flow
1. EDR agent registers with a tenant API key → row in assets.
2. Agent heartbeats; `last_seen`/`agent_status` update.
3. Analyst issues `isolate` / `unisolate` / `collect_artifact` →
   `POST /api/v1/assets/{id}/command` (RBAC: responder/engineer/admin).
4. Command is queued; agent executes on next check-in and reports back.

## Shared-hosting limits / VPS advantages
- Shared hosting can host the **management plane** (this UI + command queue) but
  cannot run always-on agent push channels; agents poll on an interval.
- VPS upgrade enables: faster/lower-latency command delivery, real-time
  isolation, larger artifact uploads, and a dedicated heartbeat worker.

## Mandatory artifacts
- **Impact Analysis:** documentation + empty-state confirmation only; the module
  is functional and waiting on agent onboarding.
- **Compatibility Report:** no code change in this task for endpoints. Fully
  compatible.
- **Regression Risk:** none (no endpoint code modified).
- **Migration Notes:** none.
- **Rollback:** n/a.
