from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import settings
from ..db import get_db
from ..models import SourceFile, User
from ..security import current_user
from ..services.ingest import clear_derived, expand_upload, pair_timing, store_bytes
from .common import get_engagement, iso

router = APIRouter(prefix="/api", tags=["ingest"])
KINDS = {"auto", "terminal", "terminal_csv", "cs_beacon", "cs_events", "activity_log"}


def source_dict(s: SourceFile) -> dict:
    return {
        "id": s.id, "kind": s.kind, "origin": s.origin, "filename": s.filename, "remote_path": s.remote_path,
        "size": s.size, "operator": s.operator, "status": s.status, "error": s.error, "stats": s.stats or {},
        "teamserver_id": s.teamserver_id, "has_timing": bool(s.timing_path), "created_at": iso(s.created_at),
        "processed_at": iso(s.processed_at),
    }


@router.post("/engagements/{eid}/upload")
async def upload(
    eid: int,
    files: list[UploadFile] = File(...),
    kind: str = Form("auto"),
    operator: str | None = Form(None),
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    """Upload terminal logs (+ optional ``<name>.timing``), CS logs, or a zip/tar of them.

    curl example::

        curl -H "X-API-Key: $FN_KEY" -F files=@session.log -F files=@session.log.timing \\
             https://fieldnotes.local/api/engagements/1/upload
    """
    eng = get_engagement(db, eid)
    if kind not in KINDS:
        raise HTTPException(400, f"kind must be one of {sorted(KINDS)}")
    limit = settings.max_upload_mb * 1024 * 1024
    raw: list[tuple[str, bytes]] = []
    for f in files:
        data = await f.read(limit + 1)
        if len(data) > limit:
            raise HTTPException(413, f"{f.filename} exceeds {settings.max_upload_mb} MB")
        try:
            raw.extend(expand_upload(f.filename or "upload.log", data))
        except ValueError as e:
            raise HTTPException(400, str(e)) from e
    results = []
    for name, data, timing in pair_timing(raw):
        sf, created = store_bytes(db, eng, name, data, "upload", operator or user.username, user.id, kind, timing)
        results.append({**source_dict(sf), "duplicate": not created})
    db.commit()
    return results


@router.get("/engagements/{eid}/sources")
def list_sources(eid: int, _: User = Depends(current_user), db: Session = Depends(get_db)):
    get_engagement(db, eid)
    rows = db.scalars(select(SourceFile).where(SourceFile.engagement_id == eid)
                      .order_by(SourceFile.created_at.desc(), SourceFile.id.desc())).all()
    return [source_dict(s) for s in rows]


def _get(db, sid) -> SourceFile:
    s = db.get(SourceFile, sid)
    if not s:
        raise HTTPException(404, "Source not found")
    return s


@router.post("/sources/{sid}/reprocess")
def reprocess(sid: int, _: User = Depends(current_user), db: Session = Depends(get_db)):
    s = _get(db, sid)
    if s.origin == "teamserver":
        # re-parse the whole mirrored file on the next poll
        clear_derived(db, s)
        s.parsed_offset = 0
        s.stats = {"lines_parsed": 0}
        from ..models import TeamServer

        ts = db.get(TeamServer, s.teamserver_id) if s.teamserver_id else None
        if ts:
            ts.poll_requested = True
    else:
        s.status = "pending"
    db.commit()
    return source_dict(s)


@router.delete("/sources/{sid}")
def delete_source(sid: int, _: User = Depends(current_user), db: Session = Depends(get_db)):
    s = _get(db, sid)
    if s.origin == "teamserver":
        raise HTTPException(400, "Team server files are re-mirrored on every poll; disable the team server instead")
    clear_derived(db, s)
    for p in (s.stored_path, s.timing_path):
        if p:
            Path(p).unlink(missing_ok=True)
    db.delete(s)
    db.commit()
    return {"ok": True}


@router.get("/sources/{sid}/raw")
def raw(sid: int, _: User = Depends(current_user), db: Session = Depends(get_db)):
    s = _get(db, sid)
    p = Path(s.stored_path)
    if not p.exists():
        raise HTTPException(404, "File missing on disk")
    return FileResponse(p, filename=Path(s.filename).name, media_type="text/plain")
