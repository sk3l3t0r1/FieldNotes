from __future__ import annotations

import csv
import hashlib
import io
import json
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse, Response
from pydantic import BaseModel
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, selectinload

from ..db import get_db
from ..models import Computer, TimelineEvent, User
from ..security import current_user
from .common import computer_summary, event_dict, get_engagement, iso

router = APIRouter(prefix="/api", tags=["timeline"])


class EventPatch(BaseModel):
    flagged: bool | None = None
    analyst_note: str | None = None


class EventIn(BaseModel):
    ts: datetime
    event_type: str = "note"
    computer_id: int | None = None
    operator: str | None = None
    command: str | None = None
    message: str | None = None
    mitre: list[str] = []


def _filtered(db: Session, eid: int, start, end, types, operators, computer_id, q, source, flagged,
              hide_estimated: bool):
    stmt = select(TimelineEvent).where(TimelineEvent.engagement_id == eid)
    if start:
        stmt = stmt.where(TimelineEvent.ts >= start)
    if end:
        stmt = stmt.where(TimelineEvent.ts <= end)
    if types:
        stmt = stmt.where(TimelineEvent.event_type.in_(types))
    if operators:
        stmt = stmt.where(TimelineEvent.operator.in_(operators))
    if computer_id:
        stmt = stmt.where(TimelineEvent.computer_id == computer_id)
    if source:
        stmt = stmt.where(TimelineEvent.source == source)
    if flagged:
        stmt = stmt.where(TimelineEvent.flagged.is_(True))
    if hide_estimated:
        stmt = stmt.where(TimelineEvent.ts_precision != "estimated")
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(or_(*(func.lower(c).like(like) for c in (
            TimelineEvent.command, TimelineEvent.message, TimelineEvent.output, TimelineEvent.hostname,
            TimelineEvent.user, TimelineEvent.ip, TimelineEvent.analyst_note))))
    return stmt


def _params(start: datetime | None = None, end: datetime | None = None, type: list[str] = Query(default=[]),
            operator: list[str] = Query(default=[]), computer_id: int | None = None, q: str = "",
            source: str | None = None, flagged: bool = False, hide_estimated: bool = False):
    return dict(start=start, end=end, types=type, operators=operator, computer_id=computer_id, q=q, source=source,
                flagged=flagged, hide_estimated=hide_estimated)


@router.get("/engagements/{eid}/timeline")
def timeline(eid: int, p: dict = Depends(_params), limit: int = 200, offset: int = 0, order: str = "asc",
             _: User = Depends(current_user), db: Session = Depends(get_db)):
    get_engagement(db, eid)
    stmt = _filtered(db, eid, **p)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    o = (TimelineEvent.ts.desc(), TimelineEvent.id.desc()) if order == "desc" else (TimelineEvent.ts, TimelineEvent.id)
    rows = db.scalars(stmt.order_by(*o).offset(offset).limit(min(limit, 2000))).all()
    return {"total": total, "items": [event_dict(e) for e in rows]}


@router.get("/engagements/{eid}/timeline/facets")
def facets(eid: int, _: User = Depends(current_user), db: Session = Depends(get_db)):
    base = TimelineEvent.engagement_id == eid
    types = db.execute(select(TimelineEvent.event_type, func.count()).where(base).group_by(TimelineEvent.event_type)).all()
    ops = db.execute(select(TimelineEvent.operator, func.count()).where(base, TimelineEvent.operator.is_not(None))
                     .group_by(TimelineEvent.operator)).all()
    rng = db.execute(select(func.min(TimelineEvent.ts), func.max(TimelineEvent.ts)).where(base)).one()
    return {"types": {t: n for t, n in types}, "operators": {o: n for o, n in ops},
            "first": iso(rng[0]), "last": iso(rng[1])}


@router.patch("/timeline/{event_id}")
def patch_event(event_id: int, body: EventPatch, _: User = Depends(current_user), db: Session = Depends(get_db)):
    e = db.get(TimelineEvent, event_id)
    if not e:
        raise HTTPException(404, "Event not found")
    for k, v in body.model_dump(exclude_unset=True).items():
        setattr(e, k, v)
    db.commit()
    return event_dict(e)


@router.post("/engagements/{eid}/timeline")
def add_event(eid: int, body: EventIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    get_engagement(db, eid)
    c = db.get(Computer, body.computer_id) if body.computer_id else None
    h = hashlib.sha256(f"manual|{user.id}|{datetime.now().isoformat()}|{body.message}".encode()).hexdigest()
    e = TimelineEvent(engagement_id=eid, computer_id=c.id if c else None, ts=body.ts, ts_precision="exact",
                      source="manual", event_type=body.event_type, operator=body.operator or user.username,
                      hostname=c.hostname if c else None, command=body.command, message=body.message,
                      mitre=body.mitre, dedupe_hash=h, flagged=True)
    db.add(e)
    db.commit()
    return event_dict(e)


@router.delete("/timeline/{event_id}")
def delete_event(event_id: int, _: User = Depends(current_user), db: Session = Depends(get_db)):
    e = db.get(TimelineEvent, event_id)
    if not e:
        raise HTTPException(404, "Event not found")
    if e.source != "manual":
        raise HTTPException(400, "Only manual events can be deleted; unflag parsed events instead")
    db.delete(e)
    db.commit()
    return {"ok": True}


# ----------------------------------------------------------------------------- exports
EXPORT_FIELDS = ["ts", "ts_precision", "source", "event_type", "operator", "hostname", "ip", "user", "process",
                 "pid", "beacon_id", "command", "message", "mitre", "analyst_note", "output"]


@router.get("/engagements/{eid}/timeline/export")
def export_timeline(eid: int, p: dict = Depends(_params), format: str = "csv", include_output: bool = False,
                    _: User = Depends(current_user), db: Session = Depends(get_db)):
    eng = get_engagement(db, eid)
    rows = [event_dict(e) for e in db.scalars(_filtered(db, eid, **p).order_by(TimelineEvent.ts, TimelineEvent.id)).all()]
    fields = EXPORT_FIELDS if include_output else EXPORT_FIELDS[:-1]
    fname = f"{eng.slug}-timeline"
    if format == "json":
        return Response(json.dumps(rows, indent=2), media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="{fname}.json"'})
    if format == "md":
        out = [f"# {eng.name} - Activity Timeline", "",
               "| Time (UTC) | Operator | Host | User | Activity | ATT&CK |", "|---|---|---|---|---|---|"]
        for r in rows:
            act = r["command"] or r["message"] or ""
            if r["command"] and r["message"]:
                act = f"`{r['command']}` - {r['message']}"
            elif r["command"]:
                act = f"`{r['command']}`"
            ts = (r["ts"] or "")[:19].replace("T", " ") + ("~" if r["ts_precision"] == "estimated" else "")
            cells = [ts, r["operator"] or "", r["hostname"] or r["ip"] or "", r["user"] or "",
                     act.replace("|", "\\|").replace("\n", " "), ", ".join(r["mitre"])]
            out.append("| " + " | ".join(cells) + " |")
            if r["analyst_note"]:
                out.append(f"| | | | | *Note: {r['analyst_note']}* | |")
        return PlainTextResponse("\n".join(out) + "\n", media_type="text/markdown",
                                 headers={"Content-Disposition": f'attachment; filename="{fname}.md"'})
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    w.writeheader()
    for r in rows:
        r = dict(r)
        r["mitre"] = ";".join(r["mitre"])
        w.writerow(r)
    return Response(buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{fname}.csv"'})


@router.get("/engagements/{eid}/export/computers")
def export_computers(eid: int, format: str = "csv", _: User = Depends(current_user), db: Session = Depends(get_db)):
    eng = get_engagement(db, eid)
    comps = db.scalars(select(Computer).where(Computer.engagement_id == eid).options(selectinload(Computer.addresses))).all()
    from ..models import Port, Software

    rows = []
    for c in comps:
        d = computer_summary(c)
        d["ports"] = [f"{p.port}/{p.proto} {p.service or ''}".strip() for p in
                      db.scalars(select(Port).where(Port.computer_id == c.id).order_by(Port.port))]
        d["software"] = [f"{s.name} {s.version or ''}".strip() for s in
                         db.scalars(select(Software).where(Software.computer_id == c.id))]
        d["notes"] = c.notes
        rows.append(d)
    if format == "json":
        return Response(json.dumps(rows, indent=2), media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="{eng.slug}-computers.json"'})
    buf = io.StringIO()
    cols = ["hostname", "fqdn", "domain", "ips", "macs", "os_name", "os_version", "os_build", "arch", "compromised",
            "ports", "first_seen", "last_seen", "tags", "notes"]
    w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
    w.writeheader()
    for r in rows:
        r = dict(r)
        for k in ("ips", "macs", "ports", "tags"):
            r[k] = "; ".join(map(str, r[k] or []))
        w.writerow(r)
    return Response(buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{eng.slug}-computers.csv"'})
