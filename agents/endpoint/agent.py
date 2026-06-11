#!/usr/bin/env python3
"""
Spectranox Endpoint Agent (cross-platform)

A minimal but real endpoint telemetry + response agent.
Posts process / network / file / persistence telemetry to the SOC,
long-polls for response commands (isolate / kill / collect).

Dependencies: Python 3.9+, `psutil`, `requests`.
    pip install psutil requests

Run as a daemon (systemd / Windows service / launchd).

Config via env or /etc/spectranox/agent.conf:
    SPECTRA_SOC_URL=https://soc.example.com
    SPECTRA_API_KEY=<prefix>.<secret>
    SPECTRA_INTERVAL=15
    SPECTRA_ASSET_TAG=prod-web-01
"""

from __future__ import annotations

import json
import os
import platform
import socket
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import psutil  # type: ignore
    import requests  # type: ignore
except ImportError:
    print("Missing deps. Run: pip install psutil requests", file=sys.stderr)
    sys.exit(1)

# Agent 2.0 advanced collectors (Sysmon/ETW/auditd/eBPF/WMI/registry/driver).
# Optional: the agent still runs its base collectors if this module is absent.
try:
    import collectors_v2  # type: ignore
    _HAS_V2 = True
except Exception:
    _HAS_V2 = False


SOC_URL = os.environ.get("SPECTRA_SOC_URL", "").rstrip("/")
API_KEY = os.environ.get("SPECTRA_API_KEY", "")
INTERVAL = int(os.environ.get("SPECTRA_INTERVAL", "15"))
ASSET_TAG = os.environ.get("SPECTRA_ASSET_TAG", socket.gethostname())
STATE_FILE = Path(os.environ.get("SPECTRA_STATE", "/var/lib/spectranox/agent.state"))
STATE_FILE.parent.mkdir(parents=True, exist_ok=True)

if not SOC_URL or not API_KEY:
    sys.exit("SPECTRA_SOC_URL and SPECTRA_API_KEY must be set")


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def get_primary_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return ""


# ---------------- State ----------------
@dataclass
class State:
    asset_id: str | None = None
    seen_pids: set[int] = field(default_factory=set)
    seen_conns: set[tuple] = field(default_factory=set)

    def load(self) -> None:
        if STATE_FILE.exists():
            try:
                d = json.loads(STATE_FILE.read_text())
                self.asset_id = d.get("asset_id")
            except Exception:
                pass

    def save(self) -> None:
        STATE_FILE.write_text(json.dumps({"asset_id": self.asset_id}))


STATE = State(); STATE.load()


# ---------------- HTTP ----------------
def post(path: str, payload: dict[str, Any], timeout: int = 10) -> dict[str, Any]:
    url = f"{SOC_URL}{path}"
    try:
        r = requests.post(
            url, json=payload, timeout=timeout,
            headers={"X-API-Key": API_KEY, "Content-Type": "application/json", "User-Agent": "spectranox-agent/2.0"},
            verify=True,
        )
        r.raise_for_status()
        return r.json() if r.content else {}
    except Exception as e:
        print(f"[spectranox] post {path} failed: {e}", file=sys.stderr)
        return {}


# ---------------- Register / heartbeat ----------------
def register() -> None:
    sysinfo = {
        "hostname": socket.gethostname(),
        "ip": get_primary_ip(),
        "os_name": platform.system(),
        "os_version": platform.release(),
        "asset_type": "endpoint",
        "agent_version": "2.1.0",
    }
    if STATE.asset_id:
        sysinfo["asset_id"] = STATE.asset_id
    resp = post("/api/v1/agent/heartbeat", sysinfo)
    if resp.get("asset_id"):
        STATE.asset_id = resp["asset_id"]
        STATE.save()
    handle_commands(resp.get("commands", []))


# ---------------- Telemetry collectors ----------------
def collect_processes() -> list[dict]:
    out = []
    now_pids = set()
    for p in psutil.process_iter(["pid", "name", "username", "cmdline", "ppid", "create_time"]):
        try:
            now_pids.add(p.info["pid"])
            if p.info["pid"] in STATE.seen_pids:
                continue
            out.append({
                "occurred_at": now_iso(),
                "source": "endpoint_agent",
                "category": "process",
                "action": "process_created",
                "host_name": socket.gethostname(),
                "user_name": p.info.get("username"),
                "process_name": p.info.get("name"),
                "process_pid": p.info.get("pid"),
                "command_line": " ".join(p.info.get("cmdline") or []),
                "severity": "INFO",
                "outcome": "success",
                "parent_process": (psutil.Process(p.info["ppid"]).name() if p.info.get("ppid") else None),
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    STATE.seen_pids = now_pids
    return out


def collect_connections() -> list[dict]:
    out = []
    now_conns = set()
    try:
        for c in psutil.net_connections(kind="inet"):
            key = (c.laddr.ip if c.laddr else "", c.laddr.port if c.laddr else 0,
                   c.raddr.ip if c.raddr else "", c.raddr.port if c.raddr else 0, c.status)
            now_conns.add(key)
            if key in STATE.seen_conns or c.status != "ESTABLISHED":
                continue
            if not c.raddr or c.raddr.ip in ("127.0.0.1", "::1"):
                continue
            try:
                proc = psutil.Process(c.pid) if c.pid else None
                pname = proc.name() if proc else None
            except Exception:
                pname = None
            out.append({
                "occurred_at": now_iso(),
                "source": "endpoint_agent",
                "category": "network",
                "action": "connection_established",
                "host_name": socket.gethostname(),
                "src_ip": c.laddr.ip if c.laddr else None,
                "src_port": c.laddr.port if c.laddr else None,
                "dst_ip": c.raddr.ip,
                "dst_port": c.raddr.port,
                "process_name": pname,
                "process_pid": c.pid,
                "severity": "INFO",
                "outcome": "success",
            })
    except (psutil.AccessDenied, PermissionError):
        pass
    STATE.seen_conns = now_conns
    return out


def collect_persistence() -> list[dict]:
    """Quick scan of common persistence locations. Lightweight; the worker
       and detection rules do the heavy lifting on the SOC side."""
    out = []
    host = socket.gethostname()
    if platform.system() == "Linux":
        for path in ["/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily",
                     "/etc/systemd/system", "/etc/rc.local"]:
            p = Path(path)
            if p.is_dir():
                for f in p.glob("*"):
                    try:
                        st = f.stat()
                        if (time.time() - st.st_mtime) < 3600:
                            out.append(_persistence_event(host, str(f), "cron_or_service_recent"))
                    except Exception:
                        continue
    elif platform.system() == "Windows":
        try:
            import winreg  # type: ignore
            for hive, path in [
                (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
                (winreg.HKEY_CURRENT_USER,  r"Software\Microsoft\Windows\CurrentVersion\Run"),
            ]:
                try:
                    with winreg.OpenKey(hive, path) as k:
                        i = 0
                        while True:
                            try:
                                n, v, _ = winreg.EnumValue(k, i)
                                out.append(_persistence_event(host, f"{path}::{n}", "registry_run_key", details=str(v)))
                                i += 1
                            except OSError:
                                break
                except FileNotFoundError:
                    continue
        except Exception:
            pass
    return out


def _persistence_event(host: str, item: str, kind: str, details: str = "") -> dict:
    return {
        "occurred_at": now_iso(),
        "source": "endpoint_agent",
        "category": "persistence",
        "action": kind,
        "host_name": host,
        "file_path": item,
        "message": details or item,
        "severity": "LOW",
        "outcome": "success",
    }


# ---------------- Response commands ----------------
def handle_commands(commands: list[dict]) -> None:
    for cmd in commands:
        cid = cmd.get("id")
        name = cmd.get("command")
        args = json.loads(cmd.get("args") or "{}") if isinstance(cmd.get("args"), str) else (cmd.get("args") or {})
        try:
            result, ok = execute_command(name, args)
        except Exception as e:
            result, ok = {"error": str(e)}, False
        post(f"/api/v1/agent/commands/{cid}/result", {"success": ok, "result": result})


def execute_command(name: str, args: dict) -> tuple[dict, bool]:
    if name == "isolate":
        return _isolate_host(), True
    if name == "unisolate":
        return _unisolate_host(), True
    if name == "kill_process":
        pid = int(args.get("pid") or 0)
        try:
            p = psutil.Process(pid); p.terminate(); p.wait(timeout=5)
            return {"killed_pid": pid}, True
        except Exception as e:
            return {"error": str(e)}, False
    if name == "collect_artifact":
        path = args.get("path", "")
        if not path or not Path(path).is_file():
            return {"error": "file_not_found"}, False
        size = Path(path).stat().st_size
        # only send small files inline; larger ones would need pre-signed upload
        return {"path": path, "size": size, "note": "inline upload not implemented in PoC"}, True
    if name == "memory_dump":
        return {"error": "platform_specific_action_not_implemented"}, False
    return {"error": "unknown_command"}, False


def _isolate_host() -> dict:
    """Host isolation — allow the SOC URL only, deny everything else.
       Best-effort, OS-specific."""
    soc_host = SOC_URL.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0]
    try:
        if platform.system() == "Linux":
            subprocess.run(["iptables", "-N", "SPECTRA"], check=False)
            subprocess.run(["iptables", "-F", "SPECTRA"], check=False)
            subprocess.run(["iptables", "-A", "SPECTRA", "-d", soc_host, "-j", "ACCEPT"], check=False)
            subprocess.run(["iptables", "-A", "SPECTRA", "-j", "DROP"], check=False)
            subprocess.run(["iptables", "-I", "OUTPUT", "-j", "SPECTRA"], check=False)
            return {"isolated": True, "method": "iptables"}
        if platform.system() == "Windows":
            subprocess.run(["netsh", "advfirewall", "firewall", "delete", "rule", "name=SpectraIso"], check=False, capture_output=True)
            subprocess.run(["netsh", "advfirewall", "firewall", "add", "rule",
                            "name=SpectraIso", "dir=out", "action=block", "enable=yes"], check=False)
            subprocess.run(["netsh", "advfirewall", "firewall", "add", "rule",
                            "name=SpectraIsoAllow", "dir=out", "action=allow",
                            "remoteip=" + soc_host], check=False)
            return {"isolated": True, "method": "netsh"}
        if platform.system() == "Darwin":
            return {"isolated": False, "method": "macos_unsupported_in_poc"}
    except Exception as e:
        return {"error": str(e)}
    return {"isolated": False}


def _unisolate_host() -> dict:
    try:
        if platform.system() == "Linux":
            subprocess.run(["iptables", "-D", "OUTPUT", "-j", "SPECTRA"], check=False)
            subprocess.run(["iptables", "-F", "SPECTRA"], check=False)
            subprocess.run(["iptables", "-X", "SPECTRA"], check=False)
        elif platform.system() == "Windows":
            subprocess.run(["netsh", "advfirewall", "firewall", "delete", "rule", "name=SpectraIso"], check=False)
            subprocess.run(["netsh", "advfirewall", "firewall", "delete", "rule", "name=SpectraIsoAllow"], check=False)
        return {"isolated": False}
    except Exception as e:
        return {"error": str(e)}


# ---------------- Main loop ----------------
V2_STATE: dict[str, Any] = {}


def main() -> None:
    register()
    if _HAS_V2:
        caps = ",".join(k for k, v in collectors_v2.capabilities().items() if v) or "none"
        print(f"[spectranox] advanced collectors enabled: {caps}", file=sys.stderr)
    persistence_every = 12  # every 12*INTERVAL seconds = ~3 min
    tick = 0
    while True:
        try:
            events = collect_processes() + collect_connections()
            if tick % persistence_every == 0:
                events += collect_persistence()
            # Agent 2.0 advanced telemetry (Sysmon/ETW/auditd/eBPF/WMI/driver).
            if _HAS_V2:
                try:
                    events += collectors_v2.collect_all(V2_STATE, tick)
                except Exception as e:
                    print(f"[spectranox] v2 collect error: {e}", file=sys.stderr)
            # Batch to stay within the server's 1000-event-per-request cap.
            for i in range(0, len(events), 500):
                post("/api/v1/agent/telemetry", {"asset_id": STATE.asset_id, "events": events[i:i + 500]})
            # heartbeat + command pull
            register()
        except Exception as e:
            print(f"[spectranox] loop error: {e}", file=sys.stderr)
        time.sleep(INTERVAL)
        tick += 1


if __name__ == "__main__":
    main()
