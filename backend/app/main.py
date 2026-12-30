from __future__ import annotations

import logging
import os
import secrets
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import func, select

from .api import auth, commands, computers, engagements, ingest, teamservers, timeline
from .config import settings
from .db import SessionLocal, init_db
from .models import User
from .security import hash_password

log = logging.getLogger("fieldnotes")


def bootstrap_admin() -> None:
    with SessionLocal() as db:
        if db.scalar(select(func.count(User.id))):
            return
        pw = settings.admin_password or secrets.token_urlsafe(14)
        db.add(User(username=settings.admin_username, display_name="Administrator", is_admin=True,
                    password_hash=hash_password(pw)))
        db.commit()
        if settings.admin_password:
            log.warning("Created admin user '%s' from FIELDNOTES_ADMIN_PASSWORD", settings.admin_username)
        else:
            log.warning("Created admin user '%s' with password: %s  (change it after logging in)",
                        settings.admin_username, pw)


@asynccontextmanager
async def lifespan(_: FastAPI):
    logging.basicConfig(level=logging.INFO)
    settings.ensure_dirs()
    init_db()
    bootstrap_admin()
    if settings.secret_key == "change-me-in-production":
        log.warning("FIELDNOTES_SECRET_KEY is the default - set a long random value before real use")
    yield


app = FastAPI(title="Fieldnotes", version="0.1.0", docs_url="/api/docs", openapi_url="/api/openapi.json",
              lifespan=lifespan)
for r in (auth, engagements, computers, commands, timeline, ingest, teamservers):
    app.include_router(r.router)


@app.get("/api/health")
def health():
    return {"ok": True}


# ------------------------------------------------------------------ single-page app
STATIC = Path(os.environ.get("FIELDNOTES_STATIC_DIR", Path(__file__).resolve().parent.parent / "static"))
if (STATIC / "assets").exists():
    app.mount("/assets", StaticFiles(directory=STATIC / "assets"), name="assets")


@app.exception_handler(404)
async def spa_fallback(request: Request, exc):
    if request.url.path.startswith("/api/") or not (STATIC / "index.html").exists():
        detail = getattr(exc, "detail", "Not found")
        return JSONResponse({"detail": detail}, status_code=404)
    return FileResponse(STATIC / "index.html")
