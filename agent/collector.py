"""Linux telemetry collector and API publisher."""

from __future__ import annotations

import argparse
import os
import platform
import socket
import time
from pathlib import Path

import httpx
import psutil

from agent.hardening import (
    DEFAULT_ALLOWED_PORTS,
    count_failed_ssh_logins,
    run_hardening_audit,
)


def read_os_name(host_root: Path) -> str:
    """Read PRETTY_NAME from /etc/os-release with platform fallback."""
    os_release = host_root / "etc" / "os-release"
    if os_release.is_file():
        for line in os_release.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("PRETTY_NAME="):
                return line.split("=", 1)[1].strip().strip('"')
    return platform.platform()


def resolve_ip(hostname: str) -> str:
    """Best-effort local IP discovery."""
    try:
        return socket.gethostbyname(hostname)
    except OSError:
        return "127.0.0.1"


def collect_snapshot(
    host_root: Path | None = None,
    hostname: str | None = None,
    listening_ports: set[int] | None = None,
) -> dict[str, object]:
    """Gather host metrics, SSH failures, and hardening audit checks into an ingest payload."""
    root = host_root or Path(os.getenv("SYSPULSE_HOST_ROOT", "/"))
    node_name = hostname or os.getenv("SYSPULSE_HOSTNAME") or socket.gethostname()

    cpu = float(psutil.cpu_percent(interval=0.2))
    mem = float(psutil.virtual_memory().percent)
    disk = float(psutil.disk_usage("/").percent)
    load_1m = float(os.getloadavg()[0]) if hasattr(os, "getloadavg") else 0.0
    uptime = max(0, int(time.time() - psutil.boot_time()))

    audit = run_hardening_audit(
        host_root=root,
        allowed_ports=DEFAULT_ALLOWED_PORTS,
        listening_ports=listening_ports,
    )
    ssh_fails = count_failed_ssh_logins(host_root=root)

    return {
        "hostname": node_name,
        "os_name": read_os_name(root),
        "ip_address": resolve_ip(socket.gethostname()),
        "cpu_percent": round(cpu, 2),
        "memory_percent": round(mem, 2),
        "disk_percent": round(disk, 2),
        "load_1m": round(load_1m, 2),
        "uptime_seconds": uptime,
        "ssh_failed_logins": ssh_fails,
        "hardening_score": audit.score,
        "checks": [c.to_dict() for c in audit.checks],
    }


def push_snapshot(api_url: str, api_key: str, payload: dict[str, object]) -> dict[str, object]:
    """POST collected snapshot to the SysPulse API."""
    endpoint = f"{api_url.rstrip('/')}/api/v1/ingest"
    response = httpx.post(
        endpoint,
        json=payload,
        headers={"X-API-Key": api_key},
        timeout=5.0,
    )
    response.raise_for_status()
    return response.json()


def run_loop(api_url: str, api_key: str, interval: int, once: bool = False) -> None:
    """Continuously collect and push node snapshots."""
    while True:
        try:
            payload = collect_snapshot()
            result = push_snapshot(api_url, api_key, payload)
            print(
                f"[syspulse-agent] pushed host={payload['hostname']} "
                f"score={payload['hardening_score']} status={result['host_status']}",
                flush=True,
            )
        except Exception as exc:  # noqa: BLE001 - keep daemon resilient across transient API restarts
            print(f"[syspulse-agent] push failed: {exc}", flush=True)

        if once:
            break
        time.sleep(interval)


def main() -> None:
    parser = argparse.ArgumentParser(description="SysPulse Linux monitoring agent")
    parser.add_argument("--api-url", default=os.getenv("SYSPULSE_API_URL", "http://localhost:8000"))
    parser.add_argument("--api-key", default=os.getenv("SYSPULSE_API_KEY", "dev-syspulse-key"))
    parser.add_argument("--interval", type=int, default=int(os.getenv("SYSPULSE_INTERVAL", "15")))
    parser.add_argument(
        "--once", action="store_true", help="Collect and send one snapshot then exit"
    )
    args = parser.parse_args()
    run_loop(args.api_url, args.api_key, args.interval, once=args.once)


if __name__ == "__main__":
    main()
