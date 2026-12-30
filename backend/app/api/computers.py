from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, selectinload

from ..db import get_db
from ..models import (
    Beacon,
    CommandRecord,
    Computer,
    ComputerAddress,
    Observation,
    Port,
    ProcessSnapshot,
    Software,
    TimelineEvent,
    User,
)
from ..parsers.extractors import split_host
from ..security import current_user
from ..services.resolver import Resolver
from .common import computer_summary, event_dict, get_computer, get_engagement, iso

router = APIRouter(prefix="/api", tags=["computers"])


class ComputerPatch(BaseModel):
    hostname: str | None = None
    fqdn: str | None = None
    domain: str | None = None
    os_name: str | None = None
    os_version: str | None = None
    notes: str | None = None
    tags: list[str] | None = None
    compromised: bool | None = None


class ComputerIn(BaseModel):
    hostname: str | None = None
    ip: str | None = None
    os_name: str | None = None
    notes: str | None = None


class MergeIn(BaseModel):
    other_id: int


@router.get("/engagements/{eid}/computers")
def list_computers(eid: int, q: str = "", compromised: bool | None = None, _: User = Depends(current_user),
                   db: Session = Depends(get_db)):
    get_engagement(db, eid)
    stmt = select(Computer).where(Computer.engagement_id == eid).options(selectinload(Computer.addresses))
    if compromised is not None:
        stmt = stmt.where(Computer.compromised.is_(compromised))
    if q:
        like = f"%{q.lower()}%"
        sub = select(ComputerAddress.computer_id).where(or_(ComputerAddress.ip.like(like),
                                                            func.lower(ComputerAddress.mac).like(like)))
        stmt = stmt.where(or_(func.lower(Computer.hostname).like(like), func.lower(Computer.fqdn).like(like),
                              func.lower(Computer.os_name).like(like), Computer.id.in_(sub)))
    comps = db.scalars(stmt).all()
    ids = [c.id for c in comps]
    counts = {}
    if ids:
        for model, key in ((Port, "ports"), (Software, "software")):
            for cid, n in db.execute(select(model.computer_id, func.count()).where(model.computer_id.in_(ids))
                                     .group_by(model.computer_id)):
                counts.setdefault(cid, {})[key] = n
        for cid, n in db.execute(select(TimelineEvent.computer_id, func.count()).where(
                TimelineEvent.computer_id.in_(ids)).group_by(TimelineEvent.computer_id)):
            counts.setdefault(cid, {})["events"] = n
        for cid, n in db.execute(select(Beacon.computer_id, func.count()).where(Beacon.computer_id.in_(ids))
                                 .group_by(Beacon.computer_id)):
            counts.setdefault(cid, {})["beacons"] = n
    out = []
    for c in comps:
        d = computer_summary(c)
        d.update({"ports": 0, "software": 0, "events": 0, "beacons": 0, **counts.get(c.id, {})})
        out.append(d)

    def ipkey(d):
        try:
            return tuple(int(x) for x in (d["ips"] or ["999.999.999.999"])[0].split("."))
        except ValueError:
            return (999,)

    out.sort(key=lambda d: (not d["compromised"], ipkey(d)))
    return out


@router.post("/engagements/{eid}/computers")
def create_computer(eid: int, body: ComputerIn, _: User = Depends(current_user), db: Session = Depends(get_db)):
    e = get_engagement(db, eid)
    from ..parsers.types import Subject

    r = Resolver(db, e)
    c = r.resolve(Subject(hostname=body.hostname, ips=[body.ip] if body.ip else []))
    if not c:
        raise HTTPException(400, "Provide a hostname or IP (operator hosts are excluded)")
    if body.ip and not any(a.ip == body.ip for a in c.addresses):
        db.add(ComputerAddress(computer=c, engagement_id=eid, ip=body.ip, dns_servers=[]))
    if body.os_name:
        c.os_name = body.os_name
    if body.notes:
        c.notes = body.notes
    db.commit()
    return computer_summary(c)


@router.get("/computers/{cid}")
def computer_detail(cid: int, _: User = Depends(current_user), db: Session = Depends(get_db)):
    c = get_computer(db, cid)
    d = computer_summary(c)
    d["notes"] = c.notes
    d["engagement_id"] = c.engagement_id
    d["extra"] = {k: v for k, v in (c.extra or {}).items() if not k.startswith("_")}
    d["addresses"] = [
        {"id": a.id, "ip": a.ip, "mac": a.mac, "interface": a.interface, "netmask": a.netmask,
         "gateway": a.gateway, "dns_servers": a.dns_servers or [], "last_seen": iso(a.last_seen)}
        for a in sorted(c.addresses, key=lambda a: (a.ip is None, a.ip or ""))
    ]
    d["ports"] = [
        {"port": p.port, "proto": p.proto, "state": p.state, "service": p.service, "version": p.version,
         "last_seen": iso(p.last_seen)}
        for p in db.scalars(select(Port).where(Port.computer_id == cid).order_by(Port.port)).all()
    ]
    d["software"] = [
        {"id": s.id, "name": s.name, "version": s.version, "vendor": s.vendor, "method": s.method,
         "last_seen": iso(s.last_seen)}
        for s in db.scalars(select(Software).where(Software.computer_id == cid).order_by(func.lower(Software.name))).all()
    ]
    snaps = db.scalars(select(ProcessSnapshot).where(ProcessSnapshot.computer_id == cid)
                       .order_by(ProcessSnapshot.captured_at.desc(), ProcessSnapshot.id.desc())).all()
    d["process_snapshots"] = [
        {"id": s.id, "captured_at": iso(s.captured_at), "method": s.method, "count": len(s.processes or [])}
        for s in snaps
    ]
    d["processes"] = snaps[0].processes if snaps else []
    d["beacons"] = [
        {"beacon_id": b.beacon_id, "session_type": b.session_type, "user": b.user, "process": b.process,
         "pid": b.pid, "arch": b.arch, "internal_ip": b.internal_ip, "external_ip": b.external_ip,
         "first_seen": iso(b.first_seen), "last_seen": iso(b.last_seen)}
        for b in db.scalars(select(Beacon).where(Beacon.computer_id == cid).order_by(Beacon.first_seen)).all()
    ]
    return d


@router.get("/computers/{cid}/processes/{sid}")
def snapshot(cid: int, sid: int, _: User = Depends(current_user), db: Session = Depends(get_db)):
    s = db.get(ProcessSnapshot, sid)
    if not s or s.computer_id != cid:
        raise HTTPException(404, "Snapshot not found")
    return {"id": s.id, "captured_at": iso(s.captured_at), "method": s.method, "processes": s.processes}


@router.get("/computers/{cid}/observations")
def observations(cid: int, _: User = Depends(current_user), db: Session = Depends(get_db)):
    from ..models import SourceFile

    rows = db.execute(
        select(Observation, SourceFile.filename).outerjoin(SourceFile, SourceFile.id == Observation.source_file_id)
        .where(Observation.computer_id == cid).order_by(Observation.observed_at.desc(), Observation.id.desc())
    ).all()
    return [
        {"id": o.id, "kind": o.kind, "summary": o.summary, "data": o.data, "command": o.command,
         "line_no": o.line_no, "observed_at": iso(o.observed_at), "source_file_id": o.source_file_id,
         "source_filename": fn}
        for o, fn in rows
    ]


@router.get("/computers/{cid}/timeline")
def computer_timeline(cid: int, _: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.scalars(select(TimelineEvent).where(TimelineEvent.computer_id == cid)
                      .order_by(TimelineEvent.ts, TimelineEvent.id)).all()
    return [event_dict(e) for e in rows]


@router.get("/computers/{cid}/commands")
def computer_commands(cid: int, _: User = Depends(current_user), db: Session = Depends(get_db)):
    from .commands import cmd_dict

    rows = db.scalars(select(CommandRecord).where(CommandRecord.computer_id == cid)
                      .order_by(CommandRecord.ts, CommandRecord.id)).all()
    return [cmd_dict(c) for c in rows]


@router.patch("/computers/{cid}")
def patch_computer(cid: int, body: ComputerPatch, _: User = Depends(current_user), db: Session = Depends(get_db)):
    c = get_computer(db, cid)
    data = body.model_dump(exclude_unset=True)
    conf = dict((c.extra or {}).get("_conf", {}))
    for k, v in data.items():
        if k == "hostname" and v:
            short, fqdn, dom = split_host(v)
            c.hostname, c.hostname_key = short, short.lower()
            if fqdn:
                c.fqdn, c.domain = fqdn, dom
            conf["hostname"] = 100
        else:
            setattr(c, k, v)
            if k in ("fqdn", "domain", "os_name", "os_version"):
                conf[k] = 100  # analyst edits beat parsers
    ex = dict(c.extra or {})
    ex["_conf"] = conf
    c.extra = ex
    db.commit()
    return computer_detail(cid, _, db)


@router.post("/computers/{cid}/merge")
def merge(cid: int, body: MergeIn, _: User = Depends(current_user), db: Session = Depends(get_db)):
    keep, drop = get_computer(db, cid), get_computer(db, body.other_id)
    if keep.engagement_id != drop.engagement_id:
        raise HTTPException(400, "Computers belong to different engagements")
    Resolver(db, get_engagement(db, keep.engagement_id)).merge(keep, drop)
    db.commit()
    return computer_detail(cid, _, db)


@router.delete("/computers/{cid}")
def delete_computer(cid: int, _: User = Depends(current_user), db: Session = Depends(get_db)):
    c = get_computer(db, cid)
    from sqlalchemy import delete as sqldelete, update

    for m in (Port, ProcessSnapshot, Software, Observation):
        db.execute(sqldelete(m).where(m.computer_id == cid))
    for m in (TimelineEvent, CommandRecord, Beacon):
        db.execute(update(m).where(m.computer_id == cid).values(computer_id=None))
    db.delete(c)
    db.commit()
    return {"ok": True}
