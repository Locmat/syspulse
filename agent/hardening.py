"""CIS-inspired RHEL/Linux hardening audit checks and SSH failure parser."""

import os
import stat
from collections import deque
from dataclasses import asdict, dataclass
from pathlib import Path

import psutil

DEFAULT_ALLOWED_PORTS: frozenset[int] = frozenset({22, 80, 443, 5432, 8000})


@dataclass(frozen=True)
class HardeningCheck:
    """Single Linux security baseline verification."""

    code: str
    title: str
    passed: bool
    detail: str
    remediation: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class HardeningAuditResult:
    """Aggregated audit score and individual check results."""

    score: int
    checks: list[HardeningCheck]


def _parse_sshd_directives(sshd_config_path: Path) -> dict[str, str]:
    """Return first effective value per directive (OpenSSH first-match-wins precedence)."""
    directives: dict[str, str] = {}
    if not sshd_config_path.is_file():
        return directives

    for raw_line in sshd_config_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        key = parts[0].strip().lower()
        val = parts[1].strip().lower()
        if key not in directives:
            directives[key] = val
    return directives


def _check_ssh_root_login(directives: dict[str, str], config_exists: bool) -> HardeningCheck:
    if not config_exists:
        return HardeningCheck(
            code="ssh_root_login_disabled",
            title="SSH Root Login Disabled",
            passed=False,
            detail="Missing /etc/ssh/sshd_config",
            remediation="sudo dnf install -y openssh-server && sudo systemctl enable --now sshd",
        )
    value = directives.get("permitrootlogin", "prohibit-password")
    passed = value in {"no", "prohibit-password", "forced-commands-only"}
    return HardeningCheck(
        code="ssh_root_login_disabled",
        title="SSH Root Login Disabled",
        passed=passed,
        detail=f"PermitRootLogin = {value}",
        remediation=(
            "sudo sed -i 's/^#*PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config "
            "&& sudo systemctl reload sshd"
        ),
    )


def _check_ssh_password_auth(directives: dict[str, str], config_exists: bool) -> HardeningCheck:
    if not config_exists:
        return HardeningCheck(
            code="ssh_password_auth_disabled",
            title="SSH Password Authentication Disabled",
            passed=False,
            detail="Missing /etc/ssh/sshd_config",
            remediation="sudo dnf install -y openssh-server && sudo systemctl enable --now sshd",
        )
    value = directives.get("passwordauthentication", "yes")
    passed = value == "no"
    return HardeningCheck(
        code="ssh_password_auth_disabled",
        title="SSH Password Authentication Disabled",
        passed=passed,
        detail=f"PasswordAuthentication = {value}",
        remediation=(
            "sudo sed -i 's/^#*PasswordAuthentication.*/PasswordAuthentication no/' "
            "/etc/ssh/sshd_config && sudo systemctl reload sshd"
        ),
    )


def _check_shadow_permissions(host_root: Path) -> HardeningCheck:
    shadow_path = host_root / "etc" / "shadow"
    if not shadow_path.exists():
        return HardeningCheck(
            code="shadow_permissions_strict",
            title="/etc/shadow Permissions Strict",
            passed=False,
            detail="Missing /etc/shadow",
            remediation="sudo chmod 0000 /etc/shadow && sudo chown root:root /etc/shadow",
        )

    mode = stat.S_IMODE(shadow_path.stat().st_mode)
    # RHEL 9 uses 0000; some distros use 0400/0600/0640 (group read only, zero world access).
    passed = (mode & 0o027) == 0 and mode in {0o000, 0o400, 0o600, 0o640}
    return HardeningCheck(
        code="shadow_permissions_strict",
        title="/etc/shadow Permissions Strict",
        passed=passed,
        detail=f"/etc/shadow mode = {mode:04o}",
        remediation="sudo chmod 0000 /etc/shadow && sudo chown root:root /etc/shadow",
    )


def _check_single_uid_zero(host_root: Path) -> HardeningCheck:
    passwd_path = host_root / "etc" / "passwd"
    if not passwd_path.is_file():
        return HardeningCheck(
            code="single_uid_zero_account",
            title="Single UID 0 Account",
            passed=False,
            detail="Missing /etc/passwd",
            remediation="awk -F: '($3 == 0 && $1 != \"root\") {print $1}' /etc/passwd",
        )

    uid_zero_users: list[str] = []
    for line in passwd_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        if not line or line.startswith("#"):
            continue
        fields = line.split(":")
        if len(fields) >= 3 and fields[2].strip() == "0":
            uid_zero_users.append(fields[0].strip())

    passed = uid_zero_users == ["root"]
    return HardeningCheck(
        code="single_uid_zero_account",
        title="Single UID 0 Account",
        passed=passed,
        detail=f"UID 0 accounts: {', '.join(uid_zero_users) or 'none'}",
        remediation="awk -F: '($3 == 0 && $1 != \"root\") {print $1}' /etc/passwd",
    )


def _check_ip_forwarding(host_root: Path) -> HardeningCheck:
    rel = Path("proc/sys/net/ipv4/ip_forward")
    candidate = host_root / rel
    if not candidate.is_file():
        candidate = Path("/") / rel

    if not candidate.is_file():
        return HardeningCheck(
            code="ip_forwarding_disabled",
            title="IPv4 Forwarding Disabled",
            passed=True,
            detail="net.ipv4.ip_forward unavailable in container",
            remediation="sudo sysctl -w net.ipv4.ip_forward=0",
        )

    value = candidate.read_text(encoding="utf-8", errors="ignore").strip()
    passed = value == "0"
    return HardeningCheck(
        code="ip_forwarding_disabled",
        title="IPv4 Forwarding Disabled",
        passed=passed,
        detail=f"net.ipv4.ip_forward = {value}",
        remediation="sudo sysctl -w net.ipv4.ip_forward=0",
    )


def _discover_listening_ports() -> set[int]:
    ports: set[int] = set()
    try:
        for conn in psutil.net_connections(kind="inet"):
            if conn.status == psutil.CONN_LISTEN and conn.laddr:
                ports.add(int(conn.laddr.port))
    except (psutil.AccessDenied, PermissionError, OSError):
        return set()
    return ports


def _check_listening_ports(
    allowed_ports: set[int] | frozenset[int],
    listening_ports: set[int] | None,
) -> HardeningCheck:
    observed = _discover_listening_ports() if listening_ports is None else listening_ports
    unexpected = sorted(p for p in observed if p not in allowed_ports)
    passed = len(unexpected) == 0
    detail = (
        "All listening ports match allowlist"
        if passed
        else f"Unexpected listening TCP ports: {', '.join(map(str, unexpected))}"
    )
    return HardeningCheck(
        code="unexpected_listening_ports",
        title="No Unexpected Listening Ports",
        passed=passed,
        detail=detail,
        remediation="sudo ss -tulpn && sudo firewall-cmd --list-all",
    )


def run_hardening_audit(
    host_root: Path | None = None,
    allowed_ports: set[int] | frozenset[int] = DEFAULT_ALLOWED_PORTS,
    listening_ports: set[int] | None = None,
) -> HardeningAuditResult:
    """Execute 6 CIS-inspired Linux/RHEL hardening checks and compute a 0-100 score."""
    root = host_root or Path(os.getenv("SYSPULSE_HOST_ROOT", "/"))
    sshd_path = root / "etc" / "ssh" / "sshd_config"
    sshd_exists = sshd_path.is_file()
    directives = _parse_sshd_directives(sshd_path)

    checks = [
        _check_ssh_root_login(directives, sshd_exists),
        _check_ssh_password_auth(directives, sshd_exists),
        _check_shadow_permissions(root),
        _check_single_uid_zero(root),
        _check_ip_forwarding(root),
        _check_listening_ports(allowed_ports, listening_ports),
    ]

    passed_count = sum(1 for c in checks if c.passed)
    score = round(100 * passed_count / len(checks))
    return HardeningAuditResult(score=score, checks=checks)


def count_failed_ssh_logins(host_root: Path | None = None, max_lines: int = 500) -> int:
    """Count recent failed SSH authentication attempts in RHEL (/var/log/secure) or Debian logs."""
    root = host_root or Path(os.getenv("SYSPULSE_HOST_ROOT", "/"))
    for rel in (Path("var/log/secure"), Path("var/log/auth.log")):
        log_path = root / rel
        if not log_path.is_file():
            continue
        with log_path.open("r", encoding="utf-8", errors="ignore") as handle:
            recent = deque(handle, maxlen=max_lines)
        return sum(
            1 for line in recent if "Failed password for" in line or "Invalid user" in line
        )
    return 0
