"""Pull Cobalt Strike logs from team servers over SSH/SFTP.

* The host key is pinned: the first successful connection records the SHA256
  fingerprint (trust on first use) unless an analyst entered one up front;
  afterwards a mismatch aborts *before* any credentials are sent.
* Files are mirrored incrementally to <data>/teamservers/<id>/... (only new
  bytes are downloaded) and parsed incrementally. The last entry of a file is
  held back until the file stops growing, so multi-line output that is still
  being written is never split.
* Read-only: the collector never writes to the team server.
"""
from __future__ import annotations

import base64
import hashlib
import io
import logging
import re
import socket
import stat
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

import paramiko
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import settings
from ..models import Engagement, SourceFile, TeamServer, utcnow
from ..parsers import cobaltstrike as cs
from ..security import decrypt_secret
from .ingest import process_cs_text

log = logging.getLogger("fieldnotes.collector")
_DATE_DIR = re.compile(r"^\d{6}$")
SKIP_DIRS = {"keystrokes", "screenshots", "downloads"}


class HostKeyMismatch(Exception):
    pass


def fingerprint(key: paramiko.PKey) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")


def _load_pkey(text: str, passphrase: str | None) -> paramiko.PKey:
    errors = []
    for cls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
        try:
            return cls.from_private_key(io.StringIO(text), password=passphrase or None)
        except (paramiko.SSHException, ValueError) as e:
            errors.append(f"{cls.__name__}: {e}")
    raise ValueError("Unsupported or encrypted private key (" + "; ".join(errors) + ")")


@dataclass
class Connection:
    transport: paramiko.Transport
    sftp: paramiko.SFTPClient
    fingerprint: str

    def close(self):
        try:
            self.sftp.close()
        finally:
            self.transport.close()


def connect(ts: TeamServer, timeout: float = 20.0) -> Connection:
    sock = socket.create_connection((ts.host, ts.port or 22), timeout=timeout)
    t = paramiko.Transport(sock)
    t.banner_timeout = timeout
    t.start_client(timeout=timeout)
    fp = fingerprint(t.get_remote_server_key())
    if ts.host_key_fingerprint and ts.host_key_fingerprint.strip() != fp:
        t.close()
        raise HostKeyMismatch(f"Host key mismatch for {ts.host}: expected {ts.host_key_fingerprint}, got {fp}")
    secret = decrypt_secret(ts.secret_enc)
    if ts.auth_type == "password":
        t.auth_password(ts.username, secret or "")
    else:
        if not secret:
            t.close()
            raise ValueError("No private key configured")
        t.auth_publickey(ts.username, _load_pkey(secret, decrypt_secret(ts.key_passphrase_enc)))
    if not t.is_authenticated():
        t.close()
        raise PermissionError("SSH authentication failed")
    return Connection(t, paramiko.SFTPClient.from_transport(t), fp)


def list_remote_logs(sftp: paramiko.SFTPClient, root: str) -> list[tuple[str, paramiko.SFTPAttributes]]:
    out: list[tuple[str, paramiko.SFTPAttributes]] = []

    def walk(path: str, depth: int):
        try:
            entries = sftp.listdir_attr(path)
        except OSError:
            return
        for a in entries:
            full = f"{path.rstrip('/')}/{a.filename}"
            if stat.S_ISDIR(a.st_mode or 0):
                if a.filename in SKIP_DIRS or depth > 3:
                    continue
                if depth == 0 and not _DATE_DIR.match(a.filename):
                    continue
                walk(full, depth + 1)
            elif a.filename.endswith(".log") and cs.path_info(full).file_kind in ("cs_beacon", "cs_events"):
                out.append((full, a))

    walk(root, 0)
    return out


def test_connection(ts: TeamServer) -> dict:
    conn = connect(ts)
    try:
        files = list_remote_logs(conn.sftp, ts.log_path)
        return {"ok": True, "fingerprint": conn.fingerprint, "log_files": len(files)}
    finally:
        conn.close()


def poll(db: Session, ts: TeamServer) -> dict:
    eng = db.get(Engagement, ts.engagement_id)
    stats = {"files": 0, "new_bytes": 0, "events": 0, "errors": 0}
    conn = connect(ts)
    try:
        if not ts.host_key_fingerprint:
            ts.host_key_fingerprint = conn.fingerprint  # trust on first use
            db.commit()
        mirror_root = settings.mirror_dir / str(ts.id)
        for rpath, attr in list_remote_logs(conn.sftp, ts.log_path):
            stats["files"] += 1
            try:
                stats["new_bytes"] += _sync_file(db, eng, ts, conn.sftp, rpath, attr, mirror_root, stats)
                db.commit()
            except Exception as e:  # noqa: BLE001
                db.rollback()
                stats["errors"] += 1
                log.exception("failed syncing %s:%s", ts.host, rpath)
                sf = db.scalar(select(SourceFile).where(SourceFile.teamserver_id == ts.id,
                                                        SourceFile.remote_path == rpath))
                if sf:
                    sf.status, sf.error = "error", f"{type(e).__name__}: {e}"[:4000]
                    db.commit()
    finally:
        conn.close()
    return stats


def _sync_file(db: Session, eng: Engagement, ts: TeamServer, sftp, rpath: str, attr, mirror_root: Path,
               stats: dict) -> int:
    rel = PurePosixPath(rpath).relative_to(PurePosixPath(ts.log_path)) if rpath.startswith(ts.log_path) \
        else PurePosixPath(rpath.lstrip("/"))
    local = mirror_root / rel
    sf = db.scalar(select(SourceFile).where(SourceFile.teamserver_id == ts.id, SourceFile.remote_path == rpath))
    info = cs.path_info(rpath)
    if sf is None:
        sf = SourceFile(engagement_id=eng.id, teamserver_id=ts.id, kind=info.file_kind, origin="teamserver",
                        filename=str(rel), remote_path=rpath, stored_path=str(local), status="done",
                        stats={"lines_parsed": 0}, size=0)
        db.add(sf)
        db.flush()
    size = attr.st_size or 0
    mtime = int(attr.st_mtime or 0)
    new_bytes = 0
    if size < sf.remote_size:  # truncated/rotated: start over
        sf.remote_size = sf.parsed_offset = 0
        sf.stats = {"lines_parsed": 0}
        local.unlink(missing_ok=True)
    if size > sf.remote_size:
        local.parent.mkdir(parents=True, exist_ok=True)
        with sftp.open(rpath, "rb") as rf, open(local, "ab") as lf:
            rf.seek(sf.remote_size)
            remaining = size - sf.remote_size
            while remaining > 0:
                chunk = rf.read(min(1 << 20, remaining))
                if not chunk:
                    break
                lf.write(chunk)
                remaining -= len(chunk)
                new_bytes += len(chunk)
        sf.remote_size += new_bytes
    grew = new_bytes > 0 or mtime != sf.remote_mtime
    sf.remote_mtime = mtime
    sf.size = sf.remote_size

    if not local.exists() or sf.parsed_offset >= sf.remote_size:
        return new_bytes
    with open(local, "rb") as f:
        f.seek(sf.parsed_offset)
        data = f.read(sf.remote_size - sf.parsed_offset)
    text = data.decode("utf-8", "surrogateescape")
    if grew:
        cut = cs.complete_prefix_length(text)
        text = text[:cut]
    if not text:
        return new_bytes
    lines_before = int((sf.stats or {}).get("lines_parsed", 0))
    result = process_cs_text(db, eng, sf, text, rpath, lines_before, ts.log_timezone or "UTC")
    consumed = len(text.encode("utf-8", "surrogateescape"))
    sf.parsed_offset += consumed
    st = dict(sf.stats or {})
    st["lines_parsed"] = lines_before + text.count("\n")
    st["events"] = int(st.get("events", 0)) + int(result.get("events", 0))
    sf.stats = st
    sf.status = "done"
    sf.error = None
    sf.processed_at = utcnow()
    stats["events"] += int(result.get("events", 0))
    return new_bytes


def due_teamservers(db: Session) -> list[TeamServer]:
    now = utcnow()
    out = []
    for ts in db.scalars(select(TeamServer).where(TeamServer.enabled.is_(True))).all():
        last = ts.last_polled_at
        if last is not None and last.tzinfo is None:
            last = last.replace(tzinfo=now.tzinfo)
        if ts.poll_requested or last is None or (now - last).total_seconds() >= (ts.poll_interval or 300):
            out.append(ts)
    return out


def run_poll(db: Session, ts: TeamServer) -> None:
    ts.poll_requested = False
    db.commit()
    try:
        s = poll(db, ts)
        ts.last_status = (f"OK: {s['files']} files, {s['new_bytes']} new bytes, {s['events']} new events"
                          + (f", {s['errors']} errors" if s["errors"] else ""))
    except Exception as e:  # noqa: BLE001
        db.rollback()
        log.warning("poll %s failed: %s", ts.host, e)
        ts = db.get(TeamServer, ts.id)
        ts.last_status = f"ERROR: {type(e).__name__}: {e}"[:2000]
    ts.last_polled_at = utcnow()
    db.commit()
