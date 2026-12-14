"""Container demo runner that prepares realistic hardened/vulnerable RHEL filesystem trees."""

from __future__ import annotations

import argparse
import os
import time
from pathlib import Path

from agent.collector import collect_snapshot, push_snapshot


def prepare_mock_root(root: Path, profile: str) -> set[int]:
    """Create a realistic RHEL-like tree on container ext4 so POSIX permissions apply cleanly."""
    (root / "etc" / "ssh").mkdir(parents=True, exist_ok=True)
    (root / "proc" / "sys" / "net" / "ipv4").mkdir(parents=True, exist_ok=True)
    (root / "var" / "log").mkdir(parents=True, exist_ok=True)

    (root / "etc" / "os-release").write_text(
        'NAME="Red Hat Enterprise Linux"\nPRETTY_NAME="Red Hat Enterprise Linux 9.3 (Plow)"\n',
        encoding="utf-8",
    )

    if profile == "hardened":
        (root / "etc" / "ssh" / "sshd_config").write_text(
            "Port 22\nPermitRootLogin no\nPasswordAuthentication no\n",
            encoding="utf-8",
        )
        (root / "etc" / "passwd").write_text(
            "root:x:0:0:root:/root:/bin/bash\nsyspulse:x:990:990:SysPulse:/opt/syspulse:/sbin/nologin\n",
            encoding="utf-8",
        )
        shadow = root / "etc" / "shadow"
        shadow.write_text("root:*:19600:0:99999:7:::\n", encoding="utf-8")
        os.chmod(shadow, 0o000)
        (root / "proc" / "sys" / "net" / "ipv4" / "ip_forward").write_text("0\n", encoding="utf-8")
        (root / "var" / "log" / "secure").write_text(
            "Dec 14 10:01:02 rhel9-prod-01 sshd[101]: Accepted publickey for ops from 10.0.1.5\n",
            encoding="utf-8",
        )
        return {22, 443, 8000}

    # Misconfigured / under-attack edge node profile
    (root / "etc" / "ssh" / "sshd_config").write_text(
        "Port 22\nPermitRootLogin yes\nPasswordAuthentication yes\n",
        encoding="utf-8",
    )
    (root / "etc" / "passwd").write_text(
        "root:x:0:0:root:/root:/bin/bash\nbackup_admin:x:0:0:backdoor:/root:/bin/bash\n",
        encoding="utf-8",
    )
    shadow = root / "etc" / "shadow"
    shadow.write_text("root:*:19600:0:99999:7:::\n", encoding="utf-8")
    os.chmod(shadow, 0o644)
    (root / "proc" / "sys" / "net" / "ipv4" / "ip_forward").write_text("1\n", encoding="utf-8")

    secure_lines = [
        f"Dec 14 10:15:{10 + i:02d} rhel9-edge-02 sshd[420{i}]: "
        "Failed password for root from 185.220.101.9 port 51204 ssh2"
        for i in range(9)
    ]
    (root / "var" / "log" / "secure").write_text("\n".join(secure_lines) + "\n", encoding="utf-8")
    return {22, 2375, 9100}


def main() -> None:
    parser = argparse.ArgumentParser(description="Run simulated RHEL node for SysPulse demo")
    parser.add_argument(
        "--profile",
        choices=["hardened", "vulnerable"],
        default=os.getenv("SYSPULSE_DEMO_PROFILE", "hardened"),
    )
    args = parser.parse_args()

    api_url = os.getenv("SYSPULSE_API_URL", "http://api:8000")
    api_key = os.getenv("SYSPULSE_API_KEY", "dev-syspulse-key")
    hostname = os.getenv("SYSPULSE_HOSTNAME", f"rhel9-{args.profile}")
    interval = int(os.getenv("SYSPULSE_INTERVAL", "8"))

    mock_root = Path("/tmp/mock-root")
    ports = prepare_mock_root(mock_root, args.profile)

    while True:
        try:
            payload = collect_snapshot(
                host_root=mock_root,
                hostname=hostname,
                listening_ports=ports,
            )
            result = push_snapshot(api_url, api_key, payload)
            print(
                f"[demo-node:{hostname}] score={payload['hardening_score']} "
                f"ssh_fails={payload['ssh_failed_logins']} status={result['host_status']}",
                flush=True,
            )
        except Exception as exc:  # noqa: BLE001
            print(f"[demo-node:{hostname}] waiting for API: {exc}", flush=True)
        time.sleep(interval)


if __name__ == "__main__":
    main()
