"""SysPulse FastAPI application and REST API."""

import hmac
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import FileResponse
from sqlalchemy import case, desc, func, select, text
from sqlalchemy.orm import Session

from app.alerts import process_alerts
from app.config import Settings, get_settings
from app.db import Base, engine, get_db
from app.models import Alert, HardeningReport, Host, MetricSnapshot
from app.schemas import (
    AlertResponse,
    HardeningCheckSchema,
    HostHistoryResponse,
    HostSummary,
    IngestPayload,
    IngestResponse,
    OverviewResponse,
    SnapshotPoint,
)

STATIC_INDEX = Path(__file__).resolve().parent / "static" / "index.html"


@asynccontextmanager
async def lifespan(_: FastAPI):
    """Ensure database schema exists on startup."""
    Base.metadata.create_all(bind=engine)
    yield


app = FastAPI(
    title="SysPulse API",
    version="1.0.0",
    description="Linux server observability, RHEL hardening audit, and alerting API",
    lifespan=lifespan,
)


def require_api_key(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    settings: Settings = Depends(get_settings),
) -> None:
    """Validate agent/operator API key with constant-time comparison."""
    if not x_api_key or not hmac.compare_digest(x_api_key, settings.api_key):
        raise HTTPException(status_code=401, detail="Invalid or missing API key")


@app.get("/", include_in_schema=False)
def dashboard() -> FileResponse:
    """Serve the embedded NOC observability dashboard."""
    return FileResponse(STATIC_INDEX)


@app.get("/health")
def health(db: Session = Depends(get_db)) -> dict[str, str]:
    """Liveness and database connectivity check."""
    db.execute(text("SELECT 1"))
    return {"status": "ok", "database": "connected"}


@app.post("/api/v1/ingest", response_model=IngestResponse, dependencies=[Depends(require_api_key)])
def ingest_telemetry(
    payload: IngestPayload,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> IngestResponse:
    """Ingest host metrics and hardening checks, evaluate alerts, and update node state."""
    now = datetime.now(timezone.utc)
    host = db.scalar(select(Host).where(Host.hostname == payload.hostname))
    if host is None:
        host = Host(
            hostname=payload.hostname,
            os_name=payload.os_name,
            ip_address=payload.ip_address,
        )
        db.add(host)
        db.flush()

    host.os_name = payload.os_name
    host.ip_address = payload.ip_address
    host.last_seen_at = now
    host.latest_cpu = payload.cpu_percent
    host.latest_memory = payload.memory_percent
    host.latest_disk = payload.disk_percent
    host.latest_load = payload.load_1m
    host.uptime_seconds = payload.uptime_seconds
    host.ssh_failed_logins = payload.ssh_failed_logins
    host.hardening_score = payload.hardening_score

    db.add(
        MetricSnapshot(
            host_id=host.id,
            recorded_at=now,
            cpu_percent=payload.cpu_percent,
            memory_percent=payload.memory_percent,
            disk_percent=payload.disk_percent,
            load_1m=payload.load_1m,
            ssh_failed_logins=payload.ssh_failed_logins,
            hardening_score=payload.hardening_score,
        )
    )

    db.add(
        HardeningReport(
            host_id=host.id,
            recorded_at=now,
            score=payload.hardening_score,
            checks_json=[check.model_dump() for check in payload.checks],
        )
    )

    host_status, created_alerts = process_alerts(db, host, payload, settings)
    host.status = host_status
    db.commit()

    return IngestResponse(
        status="accepted",
        host_status=host_status,
        alerts_triggered=created_alerts,
    )


@app.get("/api/v1/overview", response_model=OverviewResponse)
def get_overview(db: Session = Depends(get_db)) -> OverviewResponse:
    """Return aggregated fleet KPIs."""
    hosts = db.scalars(select(Host)).all()
    total = len(hosts)
    healthy = sum(1 for h in hosts if h.status == "healthy")
    warning = sum(1 for h in hosts if h.status == "warning")
    critical = sum(1 for h in hosts if h.status == "critical")
    avg_score = round(sum(h.hardening_score for h in hosts) / total, 1) if total else 0.0
    open_alerts = db.scalar(
        select(func.count(Alert.id)).where(Alert.is_resolved.is_(False))
    ) or 0

    return OverviewResponse(
        total_hosts=total,
        healthy_hosts=healthy,
        warning_hosts=warning,
        critical_hosts=critical,
        avg_hardening_score=avg_score,
        open_alerts=open_alerts,
    )


@app.get("/api/v1/hosts", response_model=list[HostSummary])
def list_hosts(db: Session = Depends(get_db)) -> list[HostSummary]:
    """List all monitored hosts ordered by severity and hostname."""
    severity_rank = case(
        (Host.status == "critical", 0),
        (Host.status == "warning", 1),
        else_=2,
    )
    hosts = db.scalars(select(Host).order_by(severity_rank, Host.hostname)).all()
    return [HostSummary.model_validate(h) for h in hosts]


@app.get("/api/v1/hosts/{hostname}/history", response_model=HostHistoryResponse)
def get_host_history(
    hostname: str,
    limit: int = Query(default=30, ge=1, le=200),
    db: Session = Depends(get_db),
) -> HostHistoryResponse:
    """Return telemetry history and latest hardening report for a single host."""
    host = db.scalar(select(Host).where(Host.hostname == hostname))
    if host is None:
        raise HTTPException(status_code=404, detail=f"Host '{hostname}' not found")

    snapshots_desc = db.scalars(
        select(MetricSnapshot)
        .where(MetricSnapshot.host_id == host.id)
        .order_by(desc(MetricSnapshot.recorded_at), desc(MetricSnapshot.id))
        .limit(limit)
    ).all()
    snapshots = list(reversed(snapshots_desc))

    latest_report = db.scalar(
        select(HardeningReport)
        .where(HardeningReport.host_id == host.id)
        .order_by(desc(HardeningReport.recorded_at), desc(HardeningReport.id))
        .limit(1)
    )
    checks = (
        [HardeningCheckSchema.model_validate(item) for item in latest_report.checks_json]
        if latest_report is not None
        else []
    )

    return HostHistoryResponse(
        host=HostSummary.model_validate(host),
        snapshots=[SnapshotPoint.model_validate(s) for s in snapshots],
        hardening_checks=checks,
    )


@app.get("/api/v1/alerts", response_model=list[AlertResponse])
def list_alerts(
    status: Literal["open", "all"] = Query(default="open"),
    db: Session = Depends(get_db),
) -> list[AlertResponse]:
    """List open or all alerts ordered newest first."""
    stmt = select(Alert).order_by(desc(Alert.created_at), desc(Alert.id))
    if status == "open":
        stmt = stmt.where(Alert.is_resolved.is_(False))
    alerts = db.scalars(stmt).all()
    return [AlertResponse.model_validate(a) for a in alerts]


@app.post(
    "/api/v1/alerts/{alert_id}/resolve",
    response_model=AlertResponse,
    dependencies=[Depends(require_api_key)],
)
def resolve_alert(alert_id: int, db: Session = Depends(get_db)) -> AlertResponse:
    """Resolve an active alert."""
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")

    if not alert.is_resolved:
        alert.is_resolved = True
        alert.resolved_at = datetime.now(timezone.utc)
        db.flush()

        # Re-evaluate host status from remaining open alerts.
        host = db.get(Host, alert.host_id)
        if host is not None:
            remaining = set(
                db.scalars(
                    select(Alert.severity).where(
                        Alert.host_id == host.id,
                        Alert.is_resolved.is_(False),
                    )
                ).all()
            )
            if "critical" in remaining:
                host.status = "critical"
            elif "warning" in remaining:
                host.status = "warning"
            else:
                host.status = "healthy"
        db.commit()
        db.refresh(alert)

    return AlertResponse.model_validate(alert)
