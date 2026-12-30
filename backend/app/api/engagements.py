from __future__ import annotations

import re
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..config import settings
from ..db import get_db
from ..models import Beacon, CommandRecord, Computer, Engagement, SourceFile, TeamServer, TimelineEvent, User
from ..security import admin_user, current_user
from .common import get_engagement, iso

router = APIRouter(prefix="/api/engagements", tags=["engagements"])


class EngagementIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    slug: str | None = Field(default=None, max_length=64)
    client: str | None = None
    kind: str = "pentest"
    start_date: datetime | None = None
    end_date: datetime | None = None
    notes: str | None = None
    operator_hosts: list[str] = []


class EngagementPatch(BaseModel):
    name: str | None = None
    client: str | None = None
    kind: str | None = None
    start_date: datetime | None = None
    end_date: datetime | None = None
    notes: str | None = None
    operator_hosts: list[str] | None = None


def slugify(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")[:64] or "engagement"


def eng_dict(e: Engagement) -> dict:
    return {"id": e.id, "name": e.name, "slug": e.slug, "client": e.client, "kind": e.kind,
            "start_date": iso(e.start_date), "end_date": iso(e.end_date), "notes": e.notes,
            "operator_hosts": e.operator_hosts or [], "created_at": iso(e.created_at),
            "inbox_path": f"{settings.inbox_display.rstrip('/')}/{e.slug}" if settings.inbox_display
            else str(settings.inbox_dir / e.slug)}


@router.get("")
def list_engagements(_: User = Depends(current_user), db: Session = Depends(get_db)):
    out = []
    for e in db.scalars(select(Engagement).order_by(Engagement.created_at.desc())).all():
        d = eng_dict(e)
        d["computers"] = db.scalar(select(func.count(Computer.id)).where(Computer.engagement_id == e.id))
        d["events"] = db.scalar(select(func.count(TimelineEvent.id)).where(TimelineEvent.engagement_id == e.id))
        out.append(d)
    return out


@router.post("")
def create_engagement(body: EngagementIn, _: User = Depends(current_user), db: Session = Depends(get_db)):
    slug = slugify(body.slug or body.name)
    base, i = slug, 2
    while db.scalar(select(Engagement.id).where(Engagement.slug == slug)):
        slug = f"{base}-{i}"
        i += 1
    e = Engagement(name=body.name, slug=slug, client=body.client, kind=body.kind, start_date=body.start_date,
                   end_date=body.end_date, notes=body.notes,
                   operator_hosts=[h.strip() for h in body.operator_hosts if h.strip()])
    db.add(e)
    db.commit()
    (settings.inbox_dir / slug).mkdir(parents=True, exist_ok=True)
    return eng_dict(e)


@router.get("/{eid}")
def get_one(eid: int, _: User = Depends(current_user), db: Session = Depends(get_db)):
    e = get_engagement(db, eid)
    d = eng_dict(e)
    d["stats"] = {
        "computers": db.scalar(select(func.count(Computer.id)).where(Computer.engagement_id == eid)),
        "compromised": db.scalar(select(func.count(Computer.id)).where(Computer.engagement_id == eid,
                                                                       Computer.compromised.is_(True))),
        "events": db.scalar(select(func.count(TimelineEvent.id)).where(TimelineEvent.engagement_id == eid)),
        "commands": db.scalar(select(func.count(CommandRecord.id)).where(CommandRecord.engagement_id == eid)),
        "beacons": db.scalar(select(func.count(Beacon.id)).where(Beacon.engagement_id == eid)),
        "sources": db.scalar(select(func.count(SourceFile.id)).where(SourceFile.engagement_id == eid)),
        "teamservers": db.scalar(select(func.count(TeamServer.id)).where(TeamServer.engagement_id == eid)),
        "pending": db.scalar(select(func.count(SourceFile.id)).where(SourceFile.engagement_id == eid,
                                                                     SourceFile.status.in_(["pending", "processing"]))),
    }
    return d


@router.patch("/{eid}")
def update(eid: int, body: EngagementPatch, _: User = Depends(current_user), db: Session = Depends(get_db)):
    e = get_engagement(db, eid)
    for k, v in body.model_dump(exclude_unset=True).items():
        if k == "operator_hosts":
            v = [h.strip() for h in (v or []) if h.strip()]
        setattr(e, k, v)
    db.commit()
    return eng_dict(e)


@router.delete("/{eid}")
def delete(eid: int, confirm: str = "", _: User = Depends(admin_user), db: Session = Depends(get_db)):
    e = get_engagement(db, eid)
    if confirm != e.slug:
        raise HTTPException(400, "Pass ?confirm=<slug> to delete an engagement and all of its data")
    from sqlalchemy import delete as sqldelete

    from ..models import ComputerAddress, Observation, Port, ProcessSnapshot, Software

    cids = select(Computer.id).where(Computer.engagement_id == eid)
    for m in (Port, ProcessSnapshot, Software):
        db.execute(sqldelete(m).where(m.computer_id.in_(cids)))
    for m in (ComputerAddress, Observation, TimelineEvent, CommandRecord, Beacon):
        db.execute(sqldelete(m).where(m.engagement_id == eid))
    db.execute(sqldelete(Computer).where(Computer.engagement_id == eid))
    db.execute(sqldelete(SourceFile).where(SourceFile.engagement_id == eid))
    db.execute(sqldelete(TeamServer).where(TeamServer.engagement_id == eid))
    db.delete(e)
    db.commit()
    return {"ok": True}
