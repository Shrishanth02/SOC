#!/usr/bin/env python3
"""
Spectranox Endpoint Agent 2.0 — advanced telemetry collectors.

Imported by agent.py. Each collector is capability-gated and fully defensive:
if the required OS facility or tool is unavailable it returns [] rather than
raising, so the agent degrades gracefully on any host.

Windows (via Windows Event Log / built-in tools):
  - Sysmon  (Microsoft-Windows-Sysmon/Operational): process, network, image
            load, driver load, registry, WMI events
  - Security log: service install (7045), new scheduled tasks (4698)
  - PowerShell/Operational: script-block logging (4104)
  - Service + driver enumeration diffs
  - WMI persistence (__EventFilter / __FilterToConsumerBinding)

Linux:
  - auditd (ausearch): execve, identity, privilege events
  - privilege escalation: setuid binary changes, sudo usage, uid transitions
  - eBPF (bpftrace): real-time exec/connect snooping  ** Requires host deploy **

ETW (Event Tracing for Windows) real-time streaming and eBPF both require
host-level kernel facilities and (optionally) extra tooling (Sysmon installed;
bpftrace/bcc installed). Where a pure-Python real-time consumer is not
available, these collectors read the corresponding OS-managed channels, which
is the production-supported, low-overhead path.
"""

from __future__ import annotations

import platform
import shutil
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any, Callable


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _run(cmd: list[str], timeout: int = 20) -> str:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.stdout or ""
    except Exception:
        return ""


def _have(tool: str) -> bool:
    return shutil.which(tool) is not None


# =====================================================================
# Capability detection
# =====================================================================
def capabilities() -> dict[str, bool]:
    sysname = platform.system()
    caps = {
        "windows_eventlog": sysname == "Windows" and _have("wevtutil"),
        "windows_services": sysname == "Windows" and _have("sc"),
        "windows_drivers": sysname == "Windows" and _have("driverquery"),
        "windows_wmi": sysname == "Windows" and _have("powershell"),
        "linux_auditd": sysname == "Linux" and (_have("ausearch") or _have("auditctl")),
        "linux_ebpf": sysname == "Linux" and _have("bpftrace"),
        "linux_privesc": sysname == "Linux",
    }
    return caps


# =====================================================================
# Windows — Event Log (Sysmon / Security / PowerShell)
# =====================================================================
_SYSMON_MAP = {
    "1":  ("process", "process_created", "INFO"),
    "3":  ("network", "connection_established", "INFO"),
    "6":  ("driver", "driver_loaded", "MEDIUM"),
    "7":  ("process", "image_loaded", "INFO"),
    "11": ("file", "file_created", "INFO"),
    "12": ("registry", "registry_event", "LOW"),
    "13": ("registry", "registry_value_set", "LOW"),
    "19": ("wmi", "wmi_filter", "HIGH"),
    "20": ("wmi", "wmi_consumer", "HIGH"),
    "21": ("wmi", "wmi_binding", "HIGH"),
    "22": ("network", "dns_query", "INFO"),
}


def _wevtutil_xml(channel: str, window_ms: int, max_events: int = 100) -> list[ET.Element]:
    """Query an event-log channel for events in the last window_ms; return <Event> elems."""
    q = f"*[System[TimeCreated[timediff(@SystemTime) <= {window_ms}]]]"
    out = _run(["wevtutil", "qe", channel, "/q:" + q, "/f:xml", "/c:" + str(max_events), "/rd:true"])
    if not out.strip():
        return []
    events: list[ET.Element] = []
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith("<Event"):
            continue
        try:
            # Strip namespaces for simpler parsing.
            cleaned = line.replace(' xmlns="http://schemas.microsoft.com/win/2004/08/events/event"', "")
            events.append(ET.fromstring(cleaned))
        except ET.ParseError:
            continue
    return events


def _event_fields(ev: ET.Element) -> dict[str, str]:
    fields: dict[str, str] = {}
    sysel = ev.find("System")
    if sysel is not None:
        eid = sysel.find("EventID")
        if eid is not None and eid.text:
            fields["_event_id"] = eid.text
    data_parent = ev.find("EventData")
    if data_parent is not None:
        for d in data_parent.findall("Data"):
            name = d.get("Name") or "Data"
            fields[name] = (d.text or "")
    return fields


def windows_sysmon(window_ms: int = 65000) -> list[dict]:
    host = platform.node()
    events: list[dict] = []
    for ev in _wevtutil_xml("Microsoft-Windows-Sysmon/Operational", window_ms):
        f = _event_fields(ev)
        eid = f.get("_event_id", "")
        category, action, severity = _SYSMON_MAP.get(eid, ("process", "sysmon_event_" + eid, "INFO"))
        ce: dict[str, Any] = {
            "occurred_at": _now_iso(), "source": "endpoint_agent", "host_name": host,
            "category": category, "action": action, "severity": severity, "outcome": "success",
            "sysmon_event_id": eid,
        }
        if f.get("Image"):           ce["process_name"] = f["Image"].rsplit("\\", 1)[-1]
        if f.get("CommandLine"):     ce["command_line"] = f["CommandLine"]
        if f.get("ParentImage"):     ce["parent_process"] = f["ParentImage"].rsplit("\\", 1)[-1]
        if f.get("User"):            ce["user_name"] = f["User"]
        if f.get("ProcessId"):       ce["process_pid"] = int(f["ProcessId"]) if f["ProcessId"].isdigit() else None
        if f.get("SourceIp"):        ce["src_ip"] = f["SourceIp"]
        if f.get("DestinationIp"):   ce["dst_ip"] = f["DestinationIp"]
        if f.get("DestinationPort") and f["DestinationPort"].isdigit(): ce["dst_port"] = int(f["DestinationPort"])
        if f.get("ImageLoaded"):     ce["file_path"] = f["ImageLoaded"]
        if f.get("TargetObject"):    ce["registry_key"] = f["TargetObject"]
        if f.get("Hashes"):          ce["message"] = f["Hashes"]
        if f.get("Query"):           ce["dns_query"] = f["Query"]
        if f.get("Signed") == "false" and category == "driver":
            ce["severity"] = "HIGH"; ce["message"] = "unsigned driver"
        events.append(ce)
    return events


def windows_security(window_ms: int = 65000) -> list[dict]:
    """Service install (7045) and scheduled-task create (4698)."""
    host = platform.node()
    out: list[dict] = []
    for ev in _wevtutil_xml("Security", window_ms):
        f = _event_fields(ev)
        eid = f.get("_event_id", "")
        if eid == "7045":
            out.append({
                "occurred_at": _now_iso(), "source": "endpoint_agent", "host_name": host,
                "category": "service", "action": "service_installed", "severity": "MEDIUM", "outcome": "success",
                "service_name": f.get("ServiceName"), "file_path": f.get("ImagePath"),
                "user_name": f.get("AccountName"), "message": "Windows service installed",
            })
        elif eid == "4698":
            out.append({
                "occurred_at": _now_iso(), "source": "endpoint_agent", "host_name": host,
                "category": "persistence", "action": "scheduled_task_created", "severity": "MEDIUM",
                "outcome": "success", "task_name": f.get("TaskName"), "user_name": f.get("SubjectUserName"),
                "message": "Scheduled task created",
            })
    return out


def windows_powershell(window_ms: int = 65000) -> list[dict]:
    """PowerShell script-block logging (4104) from Microsoft-Windows-PowerShell/Operational."""
    host = platform.node()
    out: list[dict] = []
    for ev in _wevtutil_xml("Microsoft-Windows-PowerShell/Operational", window_ms):
        f = _event_fields(ev)
        if f.get("_event_id") != "4104":
            continue
        block = f.get("ScriptBlockText", "")
        if not block:
            continue
        low = block.lower()
        suspicious = any(t in low for t in (
            "-enc", "frombase64string", "downloadstring", "invoke-expression", "iex ",
            "bypass", "hidden", "-nop", "webclient", "reflection.assembly"))
        out.append({
            "occurred_at": _now_iso(), "source": "endpoint_agent", "host_name": host,
            "category": "powershell", "action": "scriptblock_logged",
            "severity": "HIGH" if suspicious else "INFO", "outcome": "success",
            "command_line": block[:4000], "message": "PowerShell script block",
            "mitre_technique": "T1059.001",
        })
    return out


def windows_drivers(state: dict) -> list[dict]:
    """Detect newly-loaded kernel drivers by diffing driverquery output."""
    host = platform.node()
    text = _run(["driverquery", "/v", "/fo", "csv", "/nh"])
    if not text.strip():
        return []
    current = set()
    for line in text.splitlines():
        parts = [p.strip().strip('"') for p in line.split('","')]
        if parts:
            current.add(parts[0])
    prev = state.get("_drivers")
    state["_drivers"] = current
    if prev is None:
        return []  # first run establishes the baseline
    out = []
    for name in current - prev:
        out.append({
            "occurred_at": _now_iso(), "source": "endpoint_agent", "host_name": host,
            "category": "driver", "action": "driver_loaded_new", "severity": "MEDIUM",
            "outcome": "success", "message": f"New kernel driver: {name}",
        })
    return out


def windows_wmi_persistence() -> list[dict]:
    """Enumerate WMI permanent event subscriptions (a common persistence TTP)."""
    host = platform.node()
    ps = ("Get-WmiObject -Namespace root\\Subscription -Class __FilterToConsumerBinding "
          "| Select-Object -ExpandProperty Filter")
    text = _run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps])
    out = []
    for line in text.splitlines():
        line = line.strip()
        if line and "ActiveScriptEventConsumer" in line or "CommandLineEventConsumer" in line:
            out.append({
                "occurred_at": _now_iso(), "source": "endpoint_agent", "host_name": host,
                "category": "wmi", "action": "wmi_persistence", "severity": "HIGH", "outcome": "success",
                "message": "WMI permanent event subscription: " + line[:500],
                "mitre_technique": "T1546.003",
            })
    return out


# =====================================================================
# Linux — auditd / privilege escalation / eBPF
# =====================================================================
def linux_auditd(window: str = "recent") -> list[dict]:
    """Parse recent auditd execve + identity events via ausearch."""
    host = platform.node()
    if not _have("ausearch"):
        return []
    out: list[dict] = []
    raw = _run(["ausearch", "-ts", window, "-m", "execve,USER_AUTH,USER_ACCT,ADD_USER,USER_MGMT", "-i"])
    block: dict[str, str] = {}
    for line in raw.splitlines():
        if line.startswith("----"):
            if block:
                out.append(_auditd_event(host, block)); block = {}
            continue
        for tok in line.split():
            if "=" in tok:
                k, v = tok.split("=", 1)
                block[k] = v
    if block:
        out.append(_auditd_event(host, block))
    return [e for e in out if e]


def _auditd_event(host: str, b: dict[str, str]) -> dict | None:
    typ = b.get("type", "")
    if typ == "EXECVE" or "exe" in b:
        return {
            "occurred_at": _now_iso(), "source": "endpoint_agent", "host_name": host,
            "category": "process", "action": "process_created", "severity": "INFO", "outcome": "success",
            "process_name": (b.get("exe", "").rsplit("/", 1)[-1]).strip('"') or None,
            "command_line": b.get("proctitle") or b.get("a1"), "user_name": b.get("uid"),
        }
    if typ in ("USER_AUTH", "USER_ACCT"):
        return {
            "occurred_at": _now_iso(), "source": "endpoint_agent", "host_name": host,
            "category": "authentication", "action": typ.lower(),
            "severity": "INFO", "outcome": "success" if b.get("res") == "success" else "failure",
            "user_name": b.get("acct"), "message": "auditd " + typ,
        }
    return None


def linux_privesc() -> list[dict]:
    """Privilege-escalation signals: sudo usage + recently-modified setuid binaries."""
    host = platform.node()
    out: list[dict] = []

    # Recent sudo via auditd, if available.
    if _have("ausearch"):
        raw = _run(["ausearch", "-ts", "recent", "-m", "USER_CMD", "-i"])
        for line in raw.splitlines():
            if "sudo" in line or "USER_CMD" in line:
                out.append({
                    "occurred_at": _now_iso(), "source": "endpoint_agent", "host_name": host,
                    "category": "authentication", "action": "privilege_escalation_sudo",
                    "severity": "MEDIUM", "outcome": "success", "message": line[:500],
                    "mitre_technique": "T1548.003",
                })
                break

    # Setuid binaries modified in the last hour (possible GTFOBins staging).
    found = _run(["find", "/usr", "/tmp", "/home", "-perm", "-4000", "-type", "f", "-mmin", "-60"], timeout=15)
    for path in found.splitlines():
        path = path.strip()
        if path:
            out.append({
                "occurred_at": _now_iso(), "source": "endpoint_agent", "host_name": host,
                "category": "file", "action": "setuid_binary_recent", "severity": "HIGH",
                "outcome": "success", "file_path": path, "message": "Recently-modified setuid binary",
                "mitre_technique": "T1548.001",
            })
    # Tag with product so logsource-scoped Linux rules match regardless of category.
    for e in out:
        e["product"] = "linux"
    return out


def linux_ebpf(duration_s: int = 5) -> list[dict]:
    """Real-time exec snooping via bpftrace (Requires host deployment: bpftrace
       installed + CAP_BPF/root). Captures a short window of execs each cycle."""
    host = platform.node()
    if not _have("bpftrace"):
        return []
    prog = ('tracepoint:syscalls:sys_enter_execve { printf("%s|%s\\n", comm, str(args->filename)); }')
    raw = _run(["timeout", str(duration_s), "bpftrace", "-e", prog], timeout=duration_s + 5)
    out = []
    for line in raw.splitlines():
        if "|" not in line or line.startswith("Attaching"):
            continue
        comm, _, fn = line.partition("|")
        out.append({
            "occurred_at": _now_iso(), "source": "endpoint_agent", "host_name": host,
            "category": "process", "action": "ebpf_execve", "severity": "INFO", "outcome": "success",
            "process_name": comm.strip(), "file_path": fn.strip(), "message": "eBPF execve",
        })
    return out


# =====================================================================
# Orchestration
# =====================================================================
def collect_all(state: dict, tick: int) -> list[dict]:
    """Run the platform-appropriate advanced collectors. `state` carries
       baselines (e.g. driver set) between ticks; `tick` paces heavy collectors."""
    caps = capabilities()
    events: list[dict] = []
    try:
        if caps["windows_eventlog"]:
            events += windows_sysmon()
            events += windows_security()
            events += windows_powershell()
        if caps["windows_drivers"] and tick % 8 == 0:
            events += windows_drivers(state)
        if caps["windows_wmi"] and tick % 20 == 0:
            events += windows_wmi_persistence()
        if caps["linux_auditd"]:
            events += linux_auditd()
        if caps["linux_privesc"] and tick % 4 == 0:
            events += linux_privesc()
        if caps["linux_ebpf"] and tick % 4 == 0:
            events += linux_ebpf()
    except Exception as e:  # never let a collector crash the agent loop
        print(f"[spectranox] collectors_v2 error: {e}")
    return events
