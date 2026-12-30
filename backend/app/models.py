"""Database schema.

Everything below Engagement is scoped to one engagement. Parsed facts flow:

    SourceFile ──parse──> Observation(s) ──resolve──> Computer (+ addresses,
                                                      ports, processes, software)
    Cobalt Strike logs ─────────────────> TimelineEvent (+ Beacon context)
    Terminal logs ──────────────────────> CommandRecord (+ TimelineEvent when
                                                         the time is known)
"""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import TypeDecorator

from .db import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class UTCDateTime(TypeDecorator):
    """Always store UTC and always hand back timezone-aware datetimes (SQLite drops tzinfo)."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)


TZDateTime = UTCDateTime()


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    display_name: Mapped[str | None] = mapped_column(String(128))
    password_hash: Mapped[str] = mapped_column(String(255))
    api_key_hash: Mapped[str | None] = mapped_column(String(128), index=True)
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(TZDateTime, default=utcnow)


class Engagement(Base):
    __tablename__ = "engagements"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    slug: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    client: Mapped[str | None] = mapped_column(String(200))
    kind: Mapped[str] = mapped_column(String(32), default="pentest")  # pentest | redteam
    start_date: Mapped[datetime | None] = mapped_column(TZDateTime)
    end_date: Mapped[datetime | None] = mapped_column(TZDateTime)
    notes: Mapped[str | None] = mapped_column(Text)
    # Hostnames / IPs that belong to testers (excluded from computer objects).
    operator_hosts: Mapped[list] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(TZDateTime, default=utcnow)


class TeamServer(Base):
    __tablename__ = "teamservers"
    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(128))
    host: Mapped[str] = mapped_column(String(255))
    port: Mapped[int] = mapped_column(Integer, default=22)
    username: Mapped[str] = mapped_column(String(128))
    auth_type: Mapped[str] = mapped_column(String(16), default="key")  # key | password
    secret_enc: Mapped[str | None] = mapped_column(Text)  # encrypted private key or password
    key_passphrase_enc: Mapped[str | None] = mapped_column(Text)
    host_key_fingerprint: Mapped[str | None] = mapped_column(String(128))  # SHA256:...
    log_path: Mapped[str] = mapped_column(String(512), default="/opt/cobaltstrike/logs")
    log_timezone: Mapped[str] = mapped_column(String(64), default="UTC")
    poll_interval: Mapped[int] = mapped_column(Integer, default=300)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_polled_at: Mapped[datetime | None] = mapped_column(TZDateTime)
    last_status: Mapped[str | None] = mapped_column(Text)
    poll_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(TZDateTime, default=utcnow)


class SourceFile(Base):
    """A log file the system has ingested (uploaded, dropped, or mirrored via SSH)."""

    __tablename__ = "source_files"
    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id", ondelete="CASCADE"), index=True)
    teamserver_id: Mapped[int | None] = mapped_column(ForeignKey("teamservers.id", ondelete="SET NULL"))
    kind: Mapped[str] = mapped_column(String(32))  # terminal | cs_beacon | cs_events | cs_other | unknown
    origin: Mapped[str] = mapped_column(String(32))  # upload | dropdir | teamserver
    filename: Mapped[str] = mapped_column(String(512))
    remote_path: Mapped[str | None] = mapped_column(String(1024))
    stored_path: Mapped[str] = mapped_column(String(1024))
    timing_path: Mapped[str | None] = mapped_column(String(1024))
    sha256: Mapped[str | None] = mapped_column(String(64), index=True)
    size: Mapped[int] = mapped_column(Integer, default=0)
    operator: Mapped[str | None] = mapped_column(String(128))
    uploaded_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    status: Mapped[str] = mapped_column(String(16), default="pending", index=True)
    error: Mapped[str | None] = mapped_column(Text)
    stats: Mapped[dict] = mapped_column(JSON, default=dict)
    # Incremental collection bookkeeping (teamserver origin only)
    remote_size: Mapped[int] = mapped_column(Integer, default=0)
    remote_mtime: Mapped[int] = mapped_column(Integer, default=0)
    parsed_offset: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(TZDateTime, default=utcnow)
    processed_at: Mapped[datetime | None] = mapped_column(TZDateTime)

    __table_args__ = (Index("ix_source_remote", "teamserver_id", "remote_path"),)


class Computer(Base):
    __tablename__ = "computers"
    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id", ondelete="CASCADE"), index=True)
    hostname: Mapped[str | None] = mapped_column(String(255))
    hostname_key: Mapped[str | None] = mapped_column(String(255), index=True)  # lower-case short name
    fqdn: Mapped[str | None] = mapped_column(String(255))
    domain: Mapped[str | None] = mapped_column(String(255))
    os_name: Mapped[str | None] = mapped_column(String(255))
    os_version: Mapped[str | None] = mapped_column(String(128))
    os_build: Mapped[str | None] = mapped_column(String(64))
    arch: Mapped[str | None] = mapped_column(String(32))
    kernel: Mapped[str | None] = mapped_column(String(255))
    extra: Mapped[dict] = mapped_column(JSON, default=dict)
    tags: Mapped[list] = mapped_column(JSON, default=list)
    notes: Mapped[str | None] = mapped_column(Text)
    compromised: Mapped[bool] = mapped_column(Boolean, default=False)
    first_seen: Mapped[datetime | None] = mapped_column(TZDateTime)
    last_seen: Mapped[datetime | None] = mapped_column(TZDateTime)
    created_at: Mapped[datetime] = mapped_column(TZDateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(TZDateTime, default=utcnow, onupdate=utcnow)

    addresses: Mapped[list[ComputerAddress]] = relationship(
        back_populates="computer", cascade="all, delete-orphan"
    )


class ComputerAddress(Base):
    __tablename__ = "computer_addresses"
    id: Mapped[int] = mapped_column(primary_key=True)
    computer_id: Mapped[int] = mapped_column(ForeignKey("computers.id", ondelete="CASCADE"), index=True)
    engagement_id: Mapped[int] = mapped_column(Integer, index=True)
    ip: Mapped[str | None] = mapped_column(String(64), index=True)
    mac: Mapped[str | None] = mapped_column(String(32), index=True)
    interface: Mapped[str | None] = mapped_column(String(255))
    netmask: Mapped[str | None] = mapped_column(String(64))
    gateway: Mapped[str | None] = mapped_column(String(64))
    dns_servers: Mapped[list] = mapped_column(JSON, default=list)
    source_file_id: Mapped[int | None] = mapped_column(ForeignKey("source_files.id", ondelete="SET NULL"))
    first_seen: Mapped[datetime | None] = mapped_column(TZDateTime)
    last_seen: Mapped[datetime | None] = mapped_column(TZDateTime)

    computer: Mapped[Computer] = relationship(back_populates="addresses")


class Port(Base):
    __tablename__ = "ports"
    id: Mapped[int] = mapped_column(primary_key=True)
    computer_id: Mapped[int] = mapped_column(ForeignKey("computers.id", ondelete="CASCADE"), index=True)
    port: Mapped[int] = mapped_column(Integer)
    proto: Mapped[str] = mapped_column(String(8), default="tcp")
    state: Mapped[str | None] = mapped_column(String(32))
    service: Mapped[str | None] = mapped_column(String(128))
    version: Mapped[str | None] = mapped_column(String(255))
    source_file_id: Mapped[int | None] = mapped_column(ForeignKey("source_files.id", ondelete="SET NULL"))
    last_seen: Mapped[datetime | None] = mapped_column(TZDateTime)
    __table_args__ = (UniqueConstraint("computer_id", "port", "proto"),)


class ProcessSnapshot(Base):
    """One process listing (tasklist / ps) captured at a point in time."""

    __tablename__ = "process_snapshots"
    id: Mapped[int] = mapped_column(primary_key=True)
    computer_id: Mapped[int] = mapped_column(ForeignKey("computers.id", ondelete="CASCADE"), index=True)
    captured_at: Mapped[datetime | None] = mapped_column(TZDateTime)
    method: Mapped[str] = mapped_column(String(64))  # cs-ps | tasklist | ps-aux | get-process
    source_file_id: Mapped[int | None] = mapped_column(ForeignKey("source_files.id", ondelete="SET NULL"))
    processes: Mapped[list] = mapped_column(JSON, default=list)  # [{pid, ppid, name, user, arch, session, cmdline}]
    dedupe_hash: Mapped[str] = mapped_column(String(64), index=True)


class Software(Base):
    __tablename__ = "software"
    id: Mapped[int] = mapped_column(primary_key=True)
    computer_id: Mapped[int] = mapped_column(ForeignKey("computers.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(512))
    version: Mapped[str | None] = mapped_column(String(128))
    vendor: Mapped[str | None] = mapped_column(String(255))
    method: Mapped[str | None] = mapped_column(String(64))
    source_file_id: Mapped[int | None] = mapped_column(ForeignKey("source_files.id", ondelete="SET NULL"))
    first_seen: Mapped[datetime | None] = mapped_column(TZDateTime)
    last_seen: Mapped[datetime | None] = mapped_column(TZDateTime)
    __table_args__ = (UniqueConstraint("computer_id", "name", "version"),)


class Observation(Base):
    """Provenance: every fact we learned, where from, and when."""

    __tablename__ = "observations"
    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(Integer, index=True)
    computer_id: Mapped[int | None] = mapped_column(ForeignKey("computers.id", ondelete="CASCADE"), index=True)
    source_file_id: Mapped[int | None] = mapped_column(ForeignKey("source_files.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(64))  # extractor name, e.g. ipconfig, systeminfo, nmap
    summary: Mapped[str | None] = mapped_column(Text)
    data: Mapped[dict] = mapped_column(JSON, default=dict)
    command: Mapped[str | None] = mapped_column(Text)
    line_no: Mapped[int | None] = mapped_column(Integer)
    observed_at: Mapped[datetime | None] = mapped_column(TZDateTime)
    created_at: Mapped[datetime] = mapped_column(TZDateTime, default=utcnow)


class Beacon(Base):
    """Cobalt Strike session context (from [metadata] lines / events.log)."""

    __tablename__ = "beacons"
    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(Integer, index=True)
    teamserver_id: Mapped[int | None] = mapped_column(ForeignKey("teamservers.id", ondelete="SET NULL"))
    beacon_id: Mapped[str] = mapped_column(String(32), index=True)
    session_type: Mapped[str] = mapped_column(String(16), default="beacon")  # beacon | ssh
    computer_id: Mapped[int | None] = mapped_column(ForeignKey("computers.id", ondelete="SET NULL"))
    hostname: Mapped[str | None] = mapped_column(String(255))
    internal_ip: Mapped[str | None] = mapped_column(String(64))
    external_ip: Mapped[str | None] = mapped_column(String(64))
    user: Mapped[str | None] = mapped_column(String(255))
    process: Mapped[str | None] = mapped_column(String(255))
    pid: Mapped[int | None] = mapped_column(Integer)
    arch: Mapped[str | None] = mapped_column(String(32))
    os: Mapped[str | None] = mapped_column(String(128))
    first_seen: Mapped[datetime | None] = mapped_column(TZDateTime)
    last_seen: Mapped[datetime | None] = mapped_column(TZDateTime)
    __table_args__ = (UniqueConstraint("engagement_id", "beacon_id"),)


class TimelineEvent(Base):
    __tablename__ = "timeline_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(Integer, index=True)
    computer_id: Mapped[int | None] = mapped_column(ForeignKey("computers.id", ondelete="SET NULL"), index=True)
    source_file_id: Mapped[int | None] = mapped_column(ForeignKey("source_files.id", ondelete="SET NULL"))
    ts: Mapped[datetime] = mapped_column(TZDateTime, index=True)
    ts_precision: Mapped[str] = mapped_column(String(16), default="exact")  # exact | estimated
    source: Mapped[str] = mapped_column(String(32))  # cobaltstrike | terminal | manual
    event_type: Mapped[str] = mapped_column(String(32), index=True)
    operator: Mapped[str | None] = mapped_column(String(128), index=True)
    beacon_id: Mapped[str | None] = mapped_column(String(32), index=True)
    hostname: Mapped[str | None] = mapped_column(String(255))
    ip: Mapped[str | None] = mapped_column(String(64))
    user: Mapped[str | None] = mapped_column(String(255))
    process: Mapped[str | None] = mapped_column(String(255))
    pid: Mapped[int | None] = mapped_column(Integer)
    command: Mapped[str | None] = mapped_column(Text)
    message: Mapped[str | None] = mapped_column(Text)
    output: Mapped[str | None] = mapped_column(Text)
    mitre: Mapped[list] = mapped_column(JSON, default=list)
    line_no: Mapped[int | None] = mapped_column(Integer)
    flagged: Mapped[bool] = mapped_column(Boolean, default=False)  # "include in report"
    analyst_note: Mapped[str | None] = mapped_column(Text)
    dedupe_hash: Mapped[str] = mapped_column(String(64))
    __table_args__ = (UniqueConstraint("engagement_id", "dedupe_hash"),)


class CommandRecord(Base):
    """One prompt + command + output block from a terminal (script) log."""

    __tablename__ = "commands"
    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(Integer, index=True)
    source_file_id: Mapped[int] = mapped_column(ForeignKey("source_files.id", ondelete="CASCADE"), index=True)
    computer_id: Mapped[int | None] = mapped_column(ForeignKey("computers.id", ondelete="SET NULL"), index=True)
    operator: Mapped[str | None] = mapped_column(String(128))
    shell_host: Mapped[str | None] = mapped_column(String(255))  # host the prompt says we're on
    shell_user: Mapped[str | None] = mapped_column(String(128))
    cwd: Mapped[str | None] = mapped_column(String(1024))
    prompt_kind: Mapped[str | None] = mapped_column(String(32))
    target: Mapped[str | None] = mapped_column(String(255))  # remote target when inside a remote shell
    command: Mapped[str] = mapped_column(Text)
    output: Mapped[str | None] = mapped_column(Text)
    ts: Mapped[datetime | None] = mapped_column(TZDateTime, index=True)
    ts_precision: Mapped[str | None] = mapped_column(String(16))
    line_no: Mapped[int] = mapped_column(Integer)
