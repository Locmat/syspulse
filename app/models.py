"""SQLAlchemy ORM models for hosts, telemetry snapshots, hardening reports, and alerts."""

from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class Host(Base):
    """Monitored Linux server node."""

    __tablename__ = "hosts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    hostname: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    os_name: Mapped[str] = mapped_column(String(128), nullable=False)
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False, default="0.0.0.0")
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    latest_cpu: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    latest_memory: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    latest_disk: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    latest_load: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    uptime_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    ssh_failed_logins: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    hardening_score: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="healthy")

    snapshots: Mapped[list["MetricSnapshot"]] = relationship(
        back_populates="host", cascade="all, delete-orphan"
    )
    hardening_reports: Mapped[list["HardeningReport"]] = relationship(
        back_populates="host", cascade="all, delete-orphan"
    )
    alerts: Mapped[list["Alert"]] = relationship(
        back_populates="host", cascade="all, delete-orphan"
    )


class MetricSnapshot(Base):
    """Time-series telemetry sample for a host."""

    __tablename__ = "metric_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    host_id: Mapped[int] = mapped_column(
        ForeignKey("hosts.id", ondelete="CASCADE"), index=True, nullable=False
    )
    recorded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, index=True, nullable=False
    )
    cpu_percent: Mapped[float] = mapped_column(Float, nullable=False)
    memory_percent: Mapped[float] = mapped_column(Float, nullable=False)
    disk_percent: Mapped[float] = mapped_column(Float, nullable=False)
    load_1m: Mapped[float] = mapped_column(Float, nullable=False)
    ssh_failed_logins: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    hardening_score: Mapped[int] = mapped_column(Integer, nullable=False, default=100)

    host: Mapped[Host] = relationship(back_populates="snapshots")


class HardeningReport(Base):
    """Latest CIS/RHEL hardening audit checks recorded for a host."""

    __tablename__ = "hardening_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    host_id: Mapped[int] = mapped_column(
        ForeignKey("hosts.id", ondelete="CASCADE"), index=True, nullable=False
    )
    recorded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    score: Mapped[int] = mapped_column(Integer, nullable=False)
    checks_json: Mapped[list[dict]] = mapped_column(JSON, nullable=False)

    host: Mapped[Host] = relationship(back_populates="hardening_reports")


class Alert(Base):
    """Operational or security alert raised for a host."""

    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    host_id: Mapped[int] = mapped_column(
        ForeignKey("hosts.id", ondelete="CASCADE"), index=True, nullable=False
    )
    hostname: Mapped[str] = mapped_column(String(128), nullable=False)
    rule_code: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    is_resolved: Mapped[bool] = mapped_column(Boolean, default=False, index=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    host: Mapped[Host] = relationship(back_populates="alerts")
