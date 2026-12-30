from __future__ import annotations

from datetime import datetime

from fastapi import HTTPException
from sqlalchemy.orm import Session

from ..models import Computer, Engagement, TimelineEvent


def get_engagement(db: Session, eid: int) -> Engagement:
    e = db.get(Engagement, eid)
    if not e:
        raise HTTPException(404, "Engagement not found")
    return e


def get_computer(db: Session, cid: int) -> Computer:
    c = db.get(Computer, cid)
    if not c:
        raise HTTPException(404, "Computer not found")
    return c


def iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt else None


def computer_summary(c: Computer) -> dict:
    ips = [a.ip for a in c.addresses if a.ip]
    macs = sorted({a.mac for a in c.addresses if a.mac})
    return {
        "id": c.id,
        "hostname": c.hostname,
        "fqdn": c.fqdn,
        "domain": c.domain,
        "os_name": c.os_name,
        "os_version": c.os_version,
        "os_build": c.os_build,
        "arch": c.arch,
        "kernel": c.kernel,
        "ips": ips,
        "macs": macs,
        "tags": c.tags or [],
        "compromised": c.compromised,
        "first_seen": iso(c.first_seen),
        "last_seen": iso(c.last_seen),
    }


def event_dict(e: TimelineEvent) -> dict:
    return {
        "id": e.id,
        "computer_id": e.computer_id,
        "source_file_id": e.source_file_id,
        "ts": iso(e.ts),
        "ts_precision": e.ts_precision,
        "source": e.source,
        "event_type": e.event_type,
        "operator": e.operator,
        "beacon_id": e.beacon_id,
        "hostname": e.hostname,
        "ip": e.ip,
        "user": e.user,
        "process": e.process,
        "pid": e.pid,
        "command": e.command,
        "message": e.message,
        "output": e.output,
        "mitre": e.mitre or [],
        "line_no": e.line_no,
        "flagged": e.flagged,
        "analyst_note": e.analyst_note,
    }
