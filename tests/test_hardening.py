"""Unit tests for Linux/RHEL hardening checks and SSH failure parsing."""

import os
import sys
from pathlib import Path

import pytest

from agent.hardening import count_failed_ssh_logins, run_hardening_audit


def _build_base_root(tmp_path: Path) -> Path:
    (tmp_path / "etc" / "ssh").mkdir(parents=True, exist_ok=True)
    (tmp_path / "proc" / "sys" / "net" / "ipv4").mkdir(parents=True, exist_ok=True)
    (tmp_path / "var" / "log").mkdir(parents=True, exist_ok=True)

    (tmp_path / "etc" / "ssh" / "sshd_config").write_text(
        "# Hardened SSH config\nPermitRootLogin no\nPasswordAuthentication no\n",
        encoding="utf-8",
    )
    (tmp_path / "etc" / "passwd").write_text(
        "root:x:0:0:root:/root:/bin/bash\nsyspulse:x:990:990::/opt/syspulse:/sbin/nologin\n",
        encoding="utf-8",
    )
    shadow = tmp_path / "etc" / "shadow"
    shadow.write_text("root:*:19600:0:99999:7:::\n", encoding="utf-8")
    if sys.platform != "win32":
        os.chmod(shadow, 0o000)

    (tmp_path / "proc" / "sys" / "net" / "ipv4" / "ip_forward").write_text("0\n", encoding="utf-8")
    return tmp_path


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file mode bits require Linux/macOS")
def test_hardened_host_scores_100(tmp_path: Path) -> None:
    root = _build_base_root(tmp_path)
    result = run_hardening_audit(host_root=root, listening_ports={22, 443, 8000})

    assert result.score == 100
    assert all(check.passed for check in result.checks)


def test_sshd_first_match_precedence_and_uid_zero_detection(tmp_path: Path) -> None:
    root = _build_base_root(tmp_path)
    # OpenSSH applies the first matching directive; later overrides do not replace it.
    (root / "etc" / "ssh" / "sshd_config").write_text(
        "PermitRootLogin yes\nPermitRootLogin no\nPasswordAuthentication yes\n",
        encoding="utf-8",
    )
    (root / "etc" / "passwd").write_text(
        "root:x:0:0:root:/root:/bin/bash\nrogue:x:0:0:backdoor:/root:/bin/bash\n",
        encoding="utf-8",
    )
    (root / "proc" / "sys" / "net" / "ipv4" / "ip_forward").write_text("1\n", encoding="utf-8")

    result = run_hardening_audit(host_root=root, listening_ports={22, 2375})
    by_code = {c.code: c for c in result.checks}

    assert by_code["ssh_root_login_disabled"].passed is False
    assert by_code["ssh_password_auth_disabled"].passed is False
    assert by_code["single_uid_zero_account"].passed is False
    assert by_code["ip_forwarding_disabled"].passed is False
    assert by_code["unexpected_listening_ports"].passed is False
    assert "2375" in by_code["unexpected_listening_ports"].detail


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file mode bits require Linux/macOS")
def test_world_readable_shadow_fails_check(tmp_path: Path) -> None:
    root = _build_base_root(tmp_path)
    os.chmod(root / "etc" / "shadow", 0o644)

    result = run_hardening_audit(host_root=root, listening_ports={22})
    by_code = {c.code: c for c in result.checks}

    assert by_code["shadow_permissions_strict"].passed is False
    assert "0644" in by_code["shadow_permissions_strict"].detail


def test_count_failed_ssh_logins_rhel_secure_log(tmp_path: Path) -> None:
    root = _build_base_root(tmp_path)
    (root / "var" / "log" / "secure").write_text(
        "\n".join(
            [
                "Dec 14 10:00:01 host sshd[10]: Accepted publickey for ops from 10.0.0.2",
                "Dec 14 10:00:05 host sshd[11]: Failed password for root from 198.51.100.7",
                "Dec 14 10:00:09 host sshd[12]: Invalid user admin from 198.51.100.7",
                "Dec 14 10:00:12 host sshd[13]: "
                "Failed password for invalid user test from 198.51.100.7",
            ]
        ),
        encoding="utf-8",
    )

    assert count_failed_ssh_logins(host_root=root) == 3
