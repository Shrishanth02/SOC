# Attack Surface Management (ASM) Review (Task 9)

_Spectranox SOC · 2026-06-12_

## What this module is
`views/attacksurface.php` maps internet-reachable assets, their open ports, and
known vulnerabilities, scoring each asset's **exposure**. Backend:
`GET /api/v1/assets/attack-surface` (graph) and
`POST /api/v1/assets/exposure` (recompute). Tenant-scoped.

## Current state (live)
- KPI cards: external assets, top exposure, CRITICAL/HIGH/MEDIUM/LOW vuln counts.
- Surface map lists each external asset with exposure badge, ports, and vulns.
- With no external-facing assets imported yet, the map shows its empty state.

## Empty-state guidance — already present (no change required)
The view already shows actionable guidance when there are no external assets:
> "No external-facing assets yet. Import an Nmap scan or run Shodan/Censys
> enrichment, then mark assets external-facing."

This correctly tells the operator the three ways to populate ASM:
1. Import an Nmap scan (ports/services).
2. Run Shodan/Censys enrichment (external discovery).
3. Flag existing assets as external-facing.

**Classification:** empty surface = **data/onboarding state**, expected until
asset discovery is run. Not a defect.

## How it works / processing flow
1. Assets are inventoried (manual, ingest, or scan import).
2. Ports/vulns attach to assets (scan results / enrichment).
3. `exposure` recompute scores each asset from open ports + vuln severity +
   internet-reachability.
4. The graph endpoint returns nodes (asset/port/vuln) + edges; the UI renders the
   surface map and severity rollups.

## Exposure scoring (how to read it)
- Exposure badge ≥70 = high (rose), ≥40 = medium (amber), else low.
- Vuln severity rollups aggregate across all external assets, giving the SOC a
  prioritized remediation queue (patch CRITICAL/HIGH first).

## Shared-hosting limits / VPS advantages
- **Shared hosting:** no outbound active scanning daemon; ASM is fed by imported
  scans / API enrichment and on-demand recompute.
- **VPS:** scheduled active discovery (Nmap/masscan), continuous external
  monitoring, automatic Shodan/Censys polling, and faster large-graph recompute.

## SOC use cases
- Pre-incident: shrink the attack surface (close ports, patch exposed CVEs).
- During incident: confirm whether an exploited service was internet-reachable.
- Reporting: external-exposure posture trend for management/MSSP clients.

## Mandatory artifacts
- **Impact Analysis:** documentation/confirmation; module functional, awaiting
  asset discovery input.
- **Compatibility Report:** no code change this task. Fully compatible.
- **Regression Risk:** none (no ASM code modified).
- **Migration Notes:** none.
- **Rollback:** n/a.
