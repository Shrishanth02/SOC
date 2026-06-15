# Asset & Attack Surface Management (Task 11)

Extends the asset inventory with a vulnerability inventory, exposure scoring,
an attack-surface graph, and Nmap/Shodan/Censys connectors. Backward
compatible — the existing asset/agent inventory is unchanged.

## Components (`modules/ASM`)

| Concern | Module | Notes |
|--------|--------|-------|
| Vulnerability inventory | `VulnManager` | upsert dedup by (asset, CVE, port); per-asset + tenant rollups |
| Exposure scoring | `Exposure` | pure 0–100 score (reachability + open-port risk + vuln severity × criticality) |
| Attack-surface graph | `AttackSurface` | org → external assets → ports/vulns node-edge graph |
| Active scan import | `Nmap` | pure `nmap -oX` XML parser → open ports → assets + exposure |
| External monitoring | `Shodan`, `Censys` | internet-observed ports/services/CVEs for an IP |

## Exposure score

`Exposure::score(openPorts, externalFacing, criticality, vulnSeverities)`:
- **reachability** — external-facing dominates; +risk per open port (RDP/SMB/
  DB/Redis weighted high);
- **vulnerabilities** — weighted by CVSS severity;
- **criticality** — business criticality (1–5) scales the result (0.8–1.2×).
Clamped to 0–100. Recompute is wired into the worker (minute 45) and exposed via
`POST /api/v1/assets/exposure`.

## API

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/api/v1/assets/attack-surface` | surface graph + vuln summary |
| POST | `/api/v1/assets/exposure` | recompute all exposure scores |
| POST | `/api/v1/assets/import-scan` | import Nmap XML (`{nmap_xml, external_facing}`) |
| GET | `/api/v1/assets/{id}/vulnerabilities` | per-asset findings + tenant summary |
| POST | `/api/v1/assets/{id}/vulnerabilities` | add a finding |

UI: `/attack-surface` — exposure/vuln summary cards and a per-asset surface map
(open ports + vulnerabilities).

## Connectors

- **Nmap** — run out-of-band (`nmap -oX out.xml target`), POST the XML to
  `import-scan`. The parser is pure (no shell-out from the app).
- **Shodan** — `SHODAN_API_KEY`; `Shodan::host(ip)` → ports/services/CVEs.
- **Censys** — `CENSYS_API_ID` + `CENSYS_API_SECRET`; `Censys::host(ip)`.

## Migration
`0007_task11_asm.sql` (additive): `vulnerabilities` table + `assets`
columns (`exposure_score`, `external_facing`, `open_ports`, `last_scanned_at`).

## Tests
`php tests/run.php Task11Asm` — exposure scoring, Nmap XML parsing (incl. empty/
malformed safety), and Shodan/Censys normalizers.
