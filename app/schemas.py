"""Pydantic v2 schemas for SysPulse ingestion and query endpoints."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class HardeningCheckSchema(BaseModel):
    """Single Linux/RHEL hardening check outcome."""

    code: str
    title: str
    passed: bool
    detail: str
    remediation: str


class IngestPayload(BaseModel):
    """Telemetry and hardening payload sent by an agent node."""

    hostname: str = Field(min_length=1, max_length=128)
    os_name: str = Field(min_length=1, max_length=128)
    ip_address: str = Field(default="0.0.0.0", max_length=64)
    cpu_percent: float = Field(ge=0.0, le=100.0)
    memory_percent: float = Field(ge=0.0, le=100.0)
    disk_percent: float = Field(ge=0.0, le=100.0)
    load_1m: float = Field(ge=0.0)
    uptime_seconds: int = Field(ge=0)
    ssh_failed_logins: int = Field(ge=0)
    hardening_score: int = Field(ge=0, le=100)
    checks: list[HardeningCheckSchema] = Field(default_factory=list)


class IngestResponse(BaseModel):
    """Response returned after ingesting a node snapshot."""

    status: Literal["accepted"] = "accepted"
    host_status: Literal["healthy", "warning", "critical"]
    alerts_triggered: int


class HostSummary(BaseModel):
    """Serialized host record for fleet overview."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    hostname: str
    os_name: str
    ip_address: str
    last_seen_at: datetime
    latest_cpu: float
    latest_memory: float
    latest_disk: float
    latest_load: float
    uptime_seconds: int
    ssh_failed_logins: int
    hardening_score: int
    status: str


class SnapshotPoint(BaseModel):
    """Single historical telemetry data point."""

    model_config = ConfigDict(from_attributes=True)

    recorded_at: datetime
    cpu_percent: float
    memory_percent: float
    disk_percent: float
    load_1m: float
    ssh_failed_logins: int
    hardening_score: int


class HostHistoryResponse(BaseModel):
    """Detailed host summary, telemetry trend, and latest hardening checks."""

    host: HostSummary
    snapshots: list[SnapshotPoint]
    hardening_checks: list[HardeningCheckSchema]


class OverviewResponse(BaseModel):
    """Aggregated fleet KPIs."""

    total_hosts: int
    healthy_hosts: int
    warning_hosts: int
    critical_hosts: int
    avg_hardening_score: float
    open_alerts: int


class AlertResponse(BaseModel):
    """Serialized alert item."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    host_id: int
    hostname: str
    rule_code: str
    severity: str
    message: str
    is_resolved: bool
    created_at: datetime
    resolved_at: datetime | None
