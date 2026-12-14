"""Threshold evaluation, alert deduplication, and webhook notification."""

from dataclasses import dataclass

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.models import Alert, Host
from app.schemas import IngestPayload


@dataclass(frozen=True)
class AlertCandidate:
    rule_code: str
    severity: str
    message: str


def evaluate_conditions(payload: IngestPayload, settings: Settings) -> list[AlertCandidate]:
    """Evaluate resource and security thresholds against an ingested snapshot."""
    candidates: list[AlertCandidate] = []

    if payload.cpu_percent >= settings.cpu_crit_threshold:
        candidates.append(
            AlertCandidate(
                rule_code="high_cpu",
                severity="critical",
                message=f"CPU usage critical at {payload.cpu_percent:.1f}%",
            )
        )
    elif payload.cpu_percent >= settings.cpu_warn_threshold:
        candidates.append(
            AlertCandidate(
                rule_code="high_cpu",
                severity="warning",
                message=f"CPU usage elevated at {payload.cpu_percent:.1f}%",
            )
        )

    if payload.memory_percent >= settings.memory_warn_threshold:
        candidates.append(
            AlertCandidate(
                rule_code="high_memory",
                severity="warning",
                message=f"Memory usage elevated at {payload.memory_percent:.1f}%",
            )
        )

    if payload.disk_percent >= settings.disk_crit_threshold:
        candidates.append(
            AlertCandidate(
                rule_code="high_disk",
                severity="critical",
                message=f"Root disk usage critical at {payload.disk_percent:.1f}%",
            )
        )

    if payload.ssh_failed_logins >= settings.ssh_failed_crit_threshold:
        candidates.append(
            AlertCandidate(
                rule_code="ssh_brute_force",
                severity="critical",
                message=f"Detected {payload.ssh_failed_logins} failed SSH login attempts",
            )
        )

    if payload.hardening_score < settings.hardening_crit_threshold:
        candidates.append(
            AlertCandidate(
                rule_code="low_hardening_score",
                severity="critical",
                message=f"Hardening audit score critical ({payload.hardening_score}/100)",
            )
        )
    elif payload.hardening_score < settings.hardening_warn_threshold:
        candidates.append(
            AlertCandidate(
                rule_code="low_hardening_score",
                severity="warning",
                message=f"Hardening audit score below baseline ({payload.hardening_score}/100)",
            )
        )

    return candidates


def dispatch_webhook(webhook_url: str | None, host: Host, alert: Alert) -> None:
    """Send alert notification to an external webhook without failing ingestion."""
    if not webhook_url:
        return
    body = {
        "text": f"[SysPulse][{alert.severity.upper()}] {host.hostname}: {alert.message}",
        "hostname": host.hostname,
        "rule_code": alert.rule_code,
        "severity": alert.severity,
        "message": alert.message,
    }
    try:
        httpx.post(webhook_url, json=body, timeout=3.0)
    except httpx.HTTPError:
        # Webhook delivery is best-effort so telemetry ingestion stays resilient.
        pass


def process_alerts(
    db: Session,
    host: Host,
    payload: IngestPayload,
    settings: Settings,
) -> tuple[str, int]:
    """Create deduplicated alerts and return (derived_host_status, newly_created_count)."""
    candidates = evaluate_conditions(payload, settings)
    created_count = 0

    for item in candidates:
        existing = db.scalar(
            select(Alert).where(
                Alert.host_id == host.id,
                Alert.rule_code == item.rule_code,
                Alert.is_resolved.is_(False),
            )
        )
        if existing is not None:
            # Escalate severity if a warning condition worsened to critical.
            if existing.severity != "critical" and item.severity == "critical":
                existing.severity = "critical"
                existing.message = item.message
            continue

        new_alert = Alert(
            host_id=host.id,
            hostname=host.hostname,
            rule_code=item.rule_code,
            severity=item.severity,
            message=item.message,
            is_resolved=False,
        )
        db.add(new_alert)
        db.flush()
        dispatch_webhook(settings.webhook_url, host, new_alert)
        created_count += 1

    open_severities = set(
        db.scalars(
            select(Alert.severity).where(
                Alert.host_id == host.id,
                Alert.is_resolved.is_(False),
            )
        ).all()
    )
    candidate_severities = {c.severity for c in candidates}
    all_severities = open_severities | candidate_severities

    if "critical" in all_severities:
        host_status = "critical"
    elif "warning" in all_severities:
        host_status = "warning"
    else:
        host_status = "healthy"

    return host_status, created_count
