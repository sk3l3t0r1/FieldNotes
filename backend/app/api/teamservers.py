from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import TeamServer, User
from ..security import current_user, encrypt_secret
from ..services import collector
from .common import get_engagement, iso

router = APIRouter(prefix="/api", tags=["teamservers"])


class TeamServerIn(BaseModel):
    name: str = Field(min_length=1)
    host: str = Field(min_length=1)
    port: int = 22
    username: str = Field(min_length=1)
    auth_type: str = "key"  # key | password
    secret: str | None = None  # private key text or password (write-only)
    key_passphrase: str | None = None
    host_key_fingerprint: str | None = None
    log_path: str = "/opt/cobaltstrike/logs"
    log_timezone: str = "UTC"
    poll_interval: int = Field(default=300, ge=30)
    enabled: bool = True


class TeamServerPatch(BaseModel):
    name: str | None = None
    host: str | None = None
    port: int | None = None
    username: str | None = None
    auth_type: str | None = None
    secret: str | None = None
    key_passphrase: str | None = None
    host_key_fingerprint: str | None = None
    log_path: str | None = None
    log_timezone: str | None = None
    poll_interval: int | None = Field(default=None, ge=30)
    enabled: bool | None = None


def ts_dict(t: TeamServer) -> dict:
    return {
        "id": t.id, "engagement_id": t.engagement_id, "name": t.name, "host": t.host, "port": t.port,
        "username": t.username, "auth_type": t.auth_type, "has_secret": bool(t.secret_enc),
        "host_key_fingerprint": t.host_key_fingerprint, "log_path": t.log_path, "log_timezone": t.log_timezone,
        "poll_interval": t.poll_interval, "enabled": t.enabled, "last_polled_at": iso(t.last_polled_at),
        "last_status": t.last_status, "poll_requested": t.poll_requested,
    }


def _get(db: Session, tid: int) -> TeamServer:
    t = db.get(TeamServer, tid)
    if not t:
        raise HTTPException(404, "Team server not found")
    return t


@router.get("/engagements/{eid}/teamservers")
def list_ts(eid: int, _: User = Depends(current_user), db: Session = Depends(get_db)):
    get_engagement(db, eid)
    return [ts_dict(t) for t in db.scalars(select(TeamServer).where(TeamServer.engagement_id == eid)).all()]


@router.post("/engagements/{eid}/teamservers")
def create_ts(eid: int, body: TeamServerIn, _: User = Depends(current_user), db: Session = Depends(get_db)):
    get_engagement(db, eid)
    if body.auth_type not in ("key", "password"):
        raise HTTPException(400, "auth_type must be key or password")
    t = TeamServer(engagement_id=eid, name=body.name, host=body.host, port=body.port, username=body.username,
                   auth_type=body.auth_type, secret_enc=encrypt_secret(body.secret),
                   key_passphrase_enc=encrypt_secret(body.key_passphrase),
                   host_key_fingerprint=(body.host_key_fingerprint or "").strip() or None,
                   log_path=body.log_path.rstrip("/") or "/", log_timezone=body.log_timezone,
                   poll_interval=body.poll_interval, enabled=body.enabled)
    db.add(t)
    db.commit()
    return ts_dict(t)


@router.patch("/teamservers/{tid}")
def update_ts(tid: int, body: TeamServerPatch, _: User = Depends(current_user), db: Session = Depends(get_db)):
    t = _get(db, tid)
    data = body.model_dump(exclude_unset=True)
    if "secret" in data:
        s = data.pop("secret")
        if s:
            t.secret_enc = encrypt_secret(s)
    if "key_passphrase" in data:
        t.key_passphrase_enc = encrypt_secret(data.pop("key_passphrase"))
    if "host_key_fingerprint" in data:
        data["host_key_fingerprint"] = (data["host_key_fingerprint"] or "").strip() or None
    if "log_path" in data and data["log_path"]:
        data["log_path"] = data["log_path"].rstrip("/") or "/"
    for k, v in data.items():
        setattr(t, k, v)
    db.commit()
    return ts_dict(t)


@router.delete("/teamservers/{tid}")
def delete_ts(tid: int, _: User = Depends(current_user), db: Session = Depends(get_db)):
    t = _get(db, tid)
    db.delete(t)
    db.commit()
    return {"ok": True}


@router.post("/teamservers/{tid}/test")
async def test_ts(tid: int, _: User = Depends(current_user), db: Session = Depends(get_db)):
    t = _get(db, tid)
    try:
        res = await run_in_threadpool(collector.test_connection, t)
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}
    if not t.host_key_fingerprint:
        res["note"] = "Host key not pinned yet - it will be pinned on the first poll. Verify it matches the server."
    return res


@router.post("/teamservers/{tid}/poll")
def request_poll(tid: int, _: User = Depends(current_user), db: Session = Depends(get_db)):
    t = _get(db, tid)
    t.poll_requested = True
    db.commit()
    return ts_dict(t)
