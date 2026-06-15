# Endpoint Agent 2.0 (Task 6)

Cross-platform Python agent for real-time endpoint telemetry and remote
response. Agent 2.0 adds deep Windows and Linux collectors on top of the base
process/network/persistence telemetry. Backward compatible: the base agent
still runs if the advanced module or a host facility is absent.

## Architecture

- `agents/endpoint/agent.py` — base agent: register/heartbeat, process &
  network & persistence collectors, command long-poll, host isolation.
- `agents/endpoint/collectors_v2.py` — advanced collectors, **capability-gated
  and fully defensive** (return `[]` if the facility/tool is missing).
- Server ingestion: `POST /api/v1/agent/telemetry` → `_normalize.php` → `events`
  table → detection engine → (optional) data-lake write-through. Extra fields
  (registry_key, service_name, sysmon_event_id, …) are preserved in `events.raw`
  and are matchable by Sigma rules.

## Windows collectors

| Source | Channel / tool | Events |
|--------|----------------|--------|
| Sysmon | `Microsoft-Windows-Sysmon/Operational` (wevtutil) | process (1), network (3), driver load (6), image load (7), file (11), registry (12/13), WMI (19/20/21), DNS (22) |
| Service install | Security log 7045 | `service` / `service_installed` |
| Scheduled task | Security log 4698 | `persistence` / `scheduled_task_created` |
| PowerShell | `…/PowerShell/Operational` 4104 | `powershell` / `scriptblock_logged` (suspicious → HIGH) |
| Drivers | `driverquery` diff | new kernel driver |
| WMI persistence | `powershell` __FilterToConsumerBinding | `wmi` / `wmi_persistence` |

**Prerequisite:** install Sysmon with the provided baseline
`agents/endpoint/sysmon-config.xml`:
```
sysmon64 -accepteula -i agents\endpoint\sysmon-config.xml
```
Enable PowerShell script-block logging (GPO: *Administrative Templates →
Windows PowerShell → Turn on PowerShell Script Block Logging*).

### ETW note
Full real-time ETW streaming requires a host-level ETW consumer
(e.g. krabsetw/pywintrace) and kernel access. Sysmon (an ETW-backed,
Microsoft-supported provider) is the production path the agent consumes via the
Windows Event Log — low overhead, no custom kernel driver. **ETW real-time
consumers Require host deployment.**

## Linux collectors

| Source | Tool | Events |
|--------|------|--------|
| auditd | `ausearch` | execve, USER_AUTH/ACCT, identity changes |
| Privilege escalation | `ausearch` + `find -perm -4000` | sudo usage, recently-modified setuid binaries |
| eBPF | `bpftrace` | real-time execve snoop |

**Prerequisites:** `auditd` running (`auditctl` rules for execve recommended);
for eBPF, `bpftrace`/bcc installed and the agent running as root / CAP_BPF.
**eBPF Requires host deployment.**

## Remote response (unchanged, still supported)
`isolate`, `unisolate`, `kill_process`, `collect_artifact`, `quarantine_file`,
etc. via the `agent_commands` queue and `/api/v1/agent/commands/*`.

## Built-in detections shipped for this telemetry
`data_detections/builtin/`: `win_service_install.yml`,
`win_driver_load_unsigned.yml`, `win_wmi_persistence.yml`,
`linux_privesc_setuid.yml` (plus the existing `proc_powershell_encoded.yml`).

## Configuration (env / `/etc/spectranox/agent.conf`)
```
SPECTRA_SOC_URL=https://soc.example.com
SPECTRA_API_KEY=<prefix>.<secret>
SPECTRA_INTERVAL=15
SPECTRA_ASSET_TAG=prod-web-01
```
`pip install psutil requests`. Run under systemd / a Windows service / launchd.

## Tests
`php tests/run.php Task6Agent` — built-in rules compile and fire on
representative service-install / driver / WMI / Linux-privesc telemetry (and
not on benign events). Python modules are syntax-checked via `py_compile`.
