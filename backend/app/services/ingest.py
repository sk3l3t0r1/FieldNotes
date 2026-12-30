"""Turn stored log files into commands, timeline events and computer facts."""
from __future__ import annotations

import hashlib
import io
import logging
import re
import shutil
import tarfile
import uuid
import zipfile
from collections import deque
from datetime import datetime
from pathlib import Path, PurePosixPath

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..config import settings
from ..models import (
    Beacon,
    CommandRecord,
    Computer,
    Engagement,
    Observation as ObservationRow,
    ProcessSnapshot,
    SourceFile,
    TimelineEvent,
    utcnow,
)
from ..parsers import activitylog, cobaltstrike as cs, terminal_csv
from ..parsers.extractors import run_extractors, useful_ip
from ..parsers.terminal import parse_script_log
from ..parsers.types import Observation, Subject
from .resolver import Resolver

log = logging.getLogger("fieldnotes.ingest")

TIMING_SUFFIXES = (".timing", ".tm", ".time")
_SAFE = re.compile(r"[^A-Za-z0-9._-]+")


# =========================================================================== storing files
def safe_name(name: str) -> str:
    return _SAFE.sub("_", PurePosixPath(name.replace("\\", "/")).name)[:180] or "file"


def detect_kind(filename: str, head: bytes) -> str:
    info = cs.path_info(filename)
    if info.file_kind in ("cs_beacon", "cs_events"):
        return info.file_kind
    if head.startswith(b"Script started on"):
        return "terminal"
    try:
        decoded = head.decode("utf-8", "replace").lstrip("\ufeff")
        if terminal_csv.looks_like_terminal_csv(decoded):
            return "terminal_csv"
        if activitylog.looks_like_activity_log(decoded):
            return "activity_log"
    except Exception:  # noqa: BLE001 - detection must never raise
        pass
    text = head.decode("utf-8", "replace")
    lines = text.splitlines()[:40]
    ent = [cs._ENTRY.match(l) for l in lines]
    ent = [m for m in ent if m]
    if ent:
        types = {m.group("type") for m in ent}
        if types & {"metadata", "input", "task", "output", "checkin"}:
            return "cs_beacon"
        if any((m.group("rest") or "").startswith("***") for m in ent):
            return "cs_events"
    if info.file_kind == "cs_other" and filename.endswith((".log", ".txt", ".typescript", ".script")) or "\x1b[" in text:
        return "terminal"
    return "terminal"


def store_bytes(
    db: Session,
    eng: Engagement,
    filename: str,
    data: bytes,
    origin: str,
    operator: str | None,
    user_id: int | None,
    kind: str = "auto",
    timing: bytes | None = None,
) -> tuple[SourceFile, bool]:
    """Save a file and queue it. Returns (source_file, created)."""
    sha = hashlib.sha256(data).hexdigest()
    existing = db.scalar(select(SourceFile).where(SourceFile.engagement_id == eng.id, SourceFile.sha256 == sha))
    if existing:
        return existing, False
    folder = settings.uploads_dir / str(eng.id)
    folder.mkdir(parents=True, exist_ok=True)
    stem = f"{uuid.uuid4().hex[:12]}_{safe_name(filename)}"
    path = folder / stem
    path.write_bytes(data)
    tpath = None
    if timing:
        tpath = folder / (stem + ".timing")
        tpath.write_bytes(timing)
    k = detect_kind(filename, data[:8192]) if kind in (None, "", "auto") else kind
    sf = SourceFile(
        engagement_id=eng.id,
        kind=k,
        origin=origin,
        filename=filename[:512],
        stored_path=str(path),
        timing_path=str(tpath) if tpath else None,
        sha256=sha,
        size=len(data),
        operator=operator,
        uploaded_by=user_id,
        status="pending",
        stats={},
    )
    db.add(sf)
    db.flush()
    return sf, True


def expand_upload(filename: str, data: bytes) -> list[tuple[str, bytes]]:
    """Unpack zip/tar archives (keeping relative paths for CS log layout)."""
    lower = filename.lower()
    members: list[tuple[str, bytes]] = []
    try:
        if lower.endswith(".zip"):
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for zi in z.infolist():
                    if zi.is_dir() or zi.file_size > settings.max_upload_mb * 1024 * 1024:
                        continue
                    members.append((zi.filename, z.read(zi)))
            return _filter_members(members)
        if lower.endswith((".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz")):
            with tarfile.open(fileobj=io.BytesIO(data)) as t:
                for ti in t.getmembers():
                    if not ti.isfile():
                        continue
                    f = t.extractfile(ti)
                    if f:
                        members.append((ti.name, f.read()))
            return _filter_members(members)
    except (zipfile.BadZipFile, tarfile.TarError) as e:
        raise ValueError(f"Could not read archive {filename}: {e}") from e
    return [(filename, data)]


def _filter_members(members: list[tuple[str, bytes]]) -> list[tuple[str, bytes]]:
    out = []
    for name, data in members:
        p = PurePosixPath(name)
        if any(part in ("keystrokes", "screenshots", "downloads", "__MACOSX") for part in p.parts):
            continue
        if p.name.startswith(".") or p.suffix.lower() in (".jpg", ".png", ".bin", ".exe", ".dll"):
            continue
        out.append((name, data))
    return out


def pair_timing(files: list[tuple[str, bytes]]) -> list[tuple[str, bytes, bytes | None]]:
    timings = {}
    rest = []
    for name, data in files:
        low = name.lower()
        base = next((name[: -len(s)] for s in TIMING_SUFFIXES if low.endswith(s)), None)
        if base is not None:
            timings[base] = data
        else:
            rest.append((name, data))
    out = []
    for name, data in rest:
        t = timings.get(name) or timings.get(name.rsplit(".", 1)[0])
        out.append((name, data, t))
    return out


# =========================================================================== processing
def clear_derived(db: Session, sf: SourceFile) -> None:
    db.execute(delete(CommandRecord).where(CommandRecord.source_file_id == sf.id))
    db.execute(delete(ObservationRow).where(ObservationRow.source_file_id == sf.id))
    db.execute(delete(TimelineEvent).where(TimelineEvent.source_file_id == sf.id))
    db.execute(delete(ProcessSnapshot).where(ProcessSnapshot.source_file_id == sf.id))


def process_source(db: Session, sf: SourceFile) -> None:
    eng = db.get(Engagement, sf.engagement_id)
    sf.status = "processing"
    sf.error = None
    db.commit()
    try:
        clear_derived(db, sf)
        if sf.kind == "terminal":
            stats = process_terminal(db, eng, sf)
        elif sf.kind in ("cs_beacon", "cs_events"):
            text = Path(sf.stored_path).read_bytes().decode("utf-8", "surrogateescape")
            stats = process_cs_text(db, eng, sf, text, sf.remote_path or sf.filename, 0, "UTC")
        elif sf.kind == "activity_log":
            stats = process_activity_log(db, eng, sf)
        elif sf.kind == "terminal_csv":
            stats = process_terminal_csv(db, eng, sf)
        else:
            stats = {"skipped": "unsupported file type"}
        sf.stats = stats
        sf.status = "done"
        sf.processed_at = utcnow()
        db.commit()
    except Exception as e:  # noqa: BLE001
        db.rollback()
        log.exception("processing %s failed", sf.filename)
        sf = db.get(SourceFile, sf.id)
        sf.status = "error"
        sf.error = f"{type(e).__name__}: {e}"[:4000]
        db.commit()


def _hash(*parts) -> str:
    return hashlib.sha256("\x1f".join("" if p is None else str(p) for p in parts).encode()).hexdigest()


# ------------------------------------------------------------------------- terminal logs
def process_terminal(db: Session, eng: Engagement, sf: SourceFile) -> dict:
    raw = Path(sf.stored_path).read_bytes()
    timing = Path(sf.timing_path).read_text(errors="replace") if sf.timing_path else None
    tl = parse_script_log(raw, timing, settings.extra_prompt_regex, eng.operator_hosts)
    r = Resolver(db, eng)
    operator = sf.operator
    n_obs = n_events = 0
    touched: set[int] = set()
    for cb in tl.commands:
        ctx = Subject(self_host=True)
        if cb.location == "remote":
            if cb.target:
                if useful_ip(cb.target):
                    ctx.ips.append(cb.target)
                else:
                    ctx.hostname = cb.target.split(".")[0]
            if cb.prompt_kind == "bash" and cb.shell_host and cb.shell_host != tl.home_host:
                ctx.hostname = cb.shell_host
        scopes = {"network"}
        if cb.location == "remote" or settings.track_local_host:
            scopes.add("self")
        target_c: Computer | None = None
        for o in run_extractors(cb.command, cb.output, scopes):
            o.line_no = cb.line_no
            c = r.observe(o, ctx if o.subject.self_host else None, sf.id, cb.ts,
                          compromised=o.subject.self_host and cb.location == "remote")
            n_obs += 1
            if c:
                touched.add(c.id)
                if o.subject.self_host:
                    target_c = c
        if cb.location == "remote" and target_c is None and not ctx.is_empty():
            target_c = r.resolve(Subject(hostname=ctx.hostname, ips=ctx.ips))
            if target_c:
                target_c.compromised = True
                if cb.ts and (target_c.last_seen is None or cb.ts > target_c.last_seen):
                    target_c.last_seen = cb.ts
        db.add(
            CommandRecord(
                engagement_id=eng.id,
                source_file_id=sf.id,
                computer_id=target_c.id if target_c else None,
                operator=operator,
                shell_host=cb.shell_host,
                shell_user=cb.shell_user,
                cwd=cb.cwd,
                prompt_kind=cb.prompt_kind,
                target=cb.target,
                command=cb.command,
                output=cb.output[:1_000_000],
                ts=cb.ts,
                ts_precision=cb.ts_precision,
                line_no=cb.line_no,
            )
        )
        if cb.ts:
            h = _hash("term", sf.sha256, cb.line_no, cb.command)
            if not db.scalar(select(TimelineEvent.id).where(TimelineEvent.engagement_id == eng.id,
                                                            TimelineEvent.dedupe_hash == h)):
                db.add(
                    TimelineEvent(
                        engagement_id=eng.id,
                        computer_id=target_c.id if target_c else None,
                        source_file_id=sf.id,
                        ts=cb.ts,
                        ts_precision="exact" if cb.ts_precision in ("exact", "prompt") else "estimated",
                        source="terminal",
                        event_type="command",
                        operator=operator,
                        hostname=(target_c.hostname if target_c else None) or (cb.target if cb.location == "remote" else cb.shell_host),
                        ip=cb.target if cb.target and useful_ip(cb.target) else None,
                        user=cb.shell_user,
                        command=cb.command,
                        message=f"{'remote' if cb.location == 'remote' else 'local'} {cb.prompt_kind} shell",
                        output=cb.output[:200_000],
                        line_no=cb.line_no,
                        dedupe_hash=h,
                        mitre=[],
                    )
                )
                n_events += 1
        db.flush()
    return {
        "commands": len(tl.commands),
        "observations": n_obs,
        "timeline_events": n_events,
        "computers_touched": len(touched),
        "home_host": tl.home_host,
        "started": tl.started.isoformat() if tl.started else None,
        "ended": tl.ended.isoformat() if tl.ended else None,
        "timing": bool(timing),
    }


# ------------------------------------------------------------------------- terminal commands (CSV)
def process_terminal_csv(db: Session, eng: Engagement, sf: SourceFile) -> dict:
    """Import a structured terminal command log (CSV/TSV).

    Columns: start_time, end_time, source_ip/hostname, destination, username,
    command, status. Each row becomes a Terminal-command record and a timeline
    'command' event, linked to the destination host. The destination is the host
    the command ran against; a command that succeeds there marks it compromised.
    Operator hosts (tester boxes / jump hosts) are never turned into computers.
    """
    raw = Path(sf.stored_path).read_bytes().decode("utf-8", "surrogateescape")
    base_date = eng.start_date.date() if eng.start_date else None
    log = terminal_csv.parse_terminal_csv(raw, base_date=base_date)
    r = Resolver(db, eng)
    operator = sf.operator  # the tester, from the upload (these rows name the account, not the operator)
    n_cmds = n_events = linked = 0
    for row in log.rows:
        computer = None
        if row.dest:
            ids = Subject(ips=[row.dest]) if useful_ip(row.dest) else Subject(hostname=row.dest)
            if not r.is_operator(ids):
                computer = r.resolve(ids, create=True)
                if computer:
                    linked += 1
                    if row.ok is not False:          # ran there (unless explicitly failed) => access
                        computer.compromised = True
                    if computer.last_seen is None or row.start > computer.last_seen:
                        computer.last_seen = row.start
                    if computer.first_seen is None or row.start < computer.first_seen:
                        computer.first_seen = row.start

        db.add(
            CommandRecord(
                engagement_id=eng.id,
                source_file_id=sf.id,
                computer_id=computer.id if computer else None,
                operator=operator,
                shell_host=row.source,
                shell_user=row.username,
                cwd=None,
                prompt_kind="csv",
                target=row.dest,
                command=row.command,
                output=None,
                ts=row.start,
                ts_precision="exact",
                line_no=row.line_no,
            )
        )
        n_cmds += 1

        bits = []
        if row.source or row.dest:
            bits.append(f"{row.source or '?'} -> {row.dest or '?'}")
        if row.end:
            bits.append(f"ended {row.end.strftime('%H:%M:%S')} UTC")
        if row.status:
            bits.append(f"status: {row.status}")
        message = " | ".join(bits) or None

        h = _hash("termcsv", sf.sha256, row.line_no, row.start.isoformat(), row.command, row.dest)
        if not db.scalar(select(TimelineEvent.id).where(TimelineEvent.engagement_id == eng.id,
                                                        TimelineEvent.dedupe_hash == h)):
            db.add(
                TimelineEvent(
                    engagement_id=eng.id,
                    computer_id=computer.id if computer else None,
                    source_file_id=sf.id,
                    ts=row.start,
                    ts_precision="exact",
                    source="terminal",
                    event_type="command",
                    operator=operator,
                    hostname=(computer.hostname if computer else (row.dest if row.dest and not useful_ip(row.dest) else None)),
                    ip=row.dest if row.dest and useful_ip(row.dest) else None,
                    user=row.username,
                    command=row.command,
                    message=message,
                    flagged=row.ok is False,         # surface failed commands for review
                    mitre=[],
                    line_no=row.line_no,
                    dedupe_hash=h,
                )
            )
            n_events += 1
        db.flush()
    stats = {"rows": len(log.rows), "commands": n_cmds, "timeline_events": n_events,
             "linked_to_hosts": linked, "skipped": log.skipped}
    if log.warnings:
        stats["warnings"] = log.warnings
    return stats


# ------------------------------------------------------------------------- activity / deconfliction logs
def process_activity_log(db: Session, eng: Engagement, sf: SourceFile) -> dict:
    """Import an operator activity log (CSV/TSV) as manual timeline events.

    Each row becomes one event, linked to the destination host when that IP is
    already known. The log is authoritative for its own rows, so re-importing
    replaces them (clear_derived has already removed this file's events).
    """
    raw = Path(sf.stored_path).read_bytes().decode("utf-8", "surrogateescape")
    # Time-only cells are assumed UTC and dated to the engagement's start date
    # (rows carry a later date forward themselves when one is present).
    base_date = eng.start_date.date() if eng.start_date else None
    log = activitylog.parse_activity_log(raw, base_date=base_date)
    r = Resolver(db, eng)
    n_events = 0
    linked = 0
    for row in log.rows:
        computer = None
        if row.dest_ip and useful_ip(row.dest_ip):
            # Link to the target host if we already know it; don't invent one.
            computer = r.resolve(Subject(ips=[row.dest_ip]), create=False)
            if computer:
                linked += 1

        bits = []
        if row.source_ip or row.dest_ip:
            bits.append(f"{row.source_ip or '?'} -> {row.dest_ip or '?'}")
        if row.end:
            bits.append(f"ended {row.end.strftime('%H:%M:%S')} UTC")
        if row.success is not None:
            bits.append("success" if row.success else "FAILED")
        if row.deconflicted is not None:
            bits.append("deconflicted" if row.deconflicted else "not deconflicted")
        message = " | ".join(bits) or None

        h = _hash("activity", sf.sha256, row.line_no, row.start.isoformat(), row.command, row.dest_ip)
        if db.scalar(select(TimelineEvent.id).where(TimelineEvent.engagement_id == eng.id,
                                                    TimelineEvent.dedupe_hash == h)):
            continue
        db.add(
            TimelineEvent(
                engagement_id=eng.id,
                computer_id=computer.id if computer else None,
                source_file_id=sf.id,
                ts=row.start,
                ts_precision="exact",
                source="activitylog",
                event_type="command" if row.command else "note",
                operator=row.operator,
                hostname=(computer.hostname if computer else None),
                ip=row.dest_ip if row.dest_ip and useful_ip(row.dest_ip) else None,
                command=row.command,
                message=message,
                analyst_note=row.notes,
                flagged=bool(row.deconflicted),
                mitre=[],
                line_no=row.line_no,
                dedupe_hash=h,
            )
        )
        n_events += 1
        if computer and (computer.last_seen is None or row.start > computer.last_seen):
            computer.last_seen = row.start
    db.flush()
    stats = {"rows": len(log.rows), "timeline_events": n_events, "linked_to_hosts": linked, "skipped": log.skipped}
    if log.warnings:
        stats["warnings"] = log.warnings
    return stats


# ------------------------------------------------------------------------- Cobalt Strike logs
def process_cs_text(
    db: Session,
    eng: Engagement,
    sf: SourceFile,
    text: str,
    path: str,
    line_offset: int,
    log_tz: str,
) -> dict:
    # PostgreSQL rejects NUL bytes and lone surrogates; byte accounting is done by
    # the caller on the original text, and this keeps line numbers unchanged.
    text = text.encode("utf-8", "surrogateescape").decode("utf-8", "replace").replace("\x00", "")
    info, entries = cs.parse_log(text, path, log_tz)
    r = Resolver(db, eng)
    if info.file_kind == "cs_events" or sf.kind == "cs_events":
        return _process_events(db, eng, sf, r, entries, line_offset)

    beacon_id = info.beacon_id or f"file{sf.id}"
    beacon = db.scalar(select(Beacon).where(Beacon.engagement_id == eng.id, Beacon.beacon_id == beacon_id))
    if beacon is None:
        beacon = Beacon(engagement_id=eng.id, beacon_id=beacon_id, teamserver_id=sf.teamserver_id,
                        session_type=info.session_type or "beacon", internal_ip=info.ip)
        db.add(beacon)
        db.flush()

    computer: Computer | None = db.get(Computer, beacon.computer_id) if beacon.computer_id else None
    if computer is None and (beacon.hostname or beacon.internal_ip):
        computer = r.resolve(Subject(hostname=beacon.hostname, ips=[beacon.internal_ip] if beacon.internal_ip else []))
        if computer:
            beacon.computer_id = computer.id

    pending: deque[TimelineEvent] = deque(
        db.scalars(
            select(TimelineEvent)
            .where(TimelineEvent.engagement_id == eng.id, TimelineEvent.beacon_id == beacon_id,
                   TimelineEvent.event_type == "command", TimelineEvent.output.is_(None))
            .order_by(TimelineEvent.ts, TimelineEvent.id)
        ).all()[-20:]
    )
    pending = deque(e for e in pending if cs.command_name(e.command or "") not in cs.NO_OUTPUT_COMMANDS)
    last_cmd: TimelineEvent | None = db.scalar(
        select(TimelineEvent).where(TimelineEvent.engagement_id == eng.id, TimelineEvent.beacon_id == beacon_id,
                                    TimelineEvent.event_type == "command")
        .order_by(TimelineEvent.ts.desc(), TimelineEvent.id.desc()).limit(1)
    )
    seen: set[str] = set()
    counts = {"entries": len(entries), "events": 0, "observations": 0}

    # Continuation lines before the first header belong to the previous chunk's
    # last entry (output that was still being written during the last poll).
    leading: list[str] = []
    for line in text.splitlines():
        if cs._ENTRY.match(line):
            break
        leading.append(line)
    lead = "\n".join(leading).strip("\n")
    if lead.strip() and last_cmd is not None:
        last_cmd.output = (last_cmd.output + "\n" if last_cmd.output else "") + lead

    def ctx_subject() -> Subject:
        return Subject(self_host=True, hostname=beacon.hostname,
                       ips=[beacon.internal_ip] if beacon.internal_ip else [])

    def new_event(e: cs.CSEntry, etype: str, **kw) -> TimelineEvent | None:
        h = _hash("cs", beacon_id, e.ts.isoformat(), e.type, e.rest, e.body)
        if h in seen:
            return None
        seen.add(h)
        existing = db.scalar(select(TimelineEvent).where(TimelineEvent.engagement_id == eng.id,
                                                         TimelineEvent.dedupe_hash == h))
        if existing:
            return existing if etype == "command" else None
        ev = TimelineEvent(
            engagement_id=eng.id,
            computer_id=computer.id if computer else None,
            source_file_id=sf.id,
            ts=e.ts,
            ts_precision="exact",
            source="cobaltstrike",
            event_type=etype,
            operator=kw.pop("operator", e.operator),
            beacon_id=beacon_id,
            hostname=beacon.hostname,
            ip=beacon.internal_ip,
            user=beacon.user,
            process=beacon.process,
            pid=beacon.pid,
            mitre=kw.pop("mitre", e.mitre or []),
            line_no=e.line_no + line_offset,
            dedupe_hash=h,
            **kw,
        )
        db.add(ev)
        db.flush()
        counts["events"] += 1
        return ev

    for e in entries:
        if e.type == "metadata":
            m = e.meta
            hostname = m.get("computer")
            ips = [x for x in (m.get("ip_a"), m.get("ip_b")) if useful_ip(x)]
            internal = info.ip if info.ip in ips else (m.get("ip_b") if useful_ip(m.get("ip_b")) else None)
            external = next((x for x in ips if x != internal), None)
            beacon.hostname = hostname or beacon.hostname
            beacon.internal_ip = internal or beacon.internal_ip
            beacon.external_ip = external or beacon.external_ip
            beacon.user = m.get("user") or beacon.user
            beacon.process = m.get("process") or beacon.process
            beacon.pid = int(m["pid"]) if str(m.get("pid", "")).isdigit() else beacon.pid
            beacon.arch = m.get("process_arch") or beacon.arch
            beacon.os = " ".join(x for x in (m.get("os"), m.get("version"), m.get("build")) if x) or beacon.os
            beacon.first_seen = beacon.first_seen or e.ts
            facts: dict = {"hostname": hostname, "addresses": [{"ip": internal}] if internal else []}
            if m.get("os"):
                facts["os_name"] = m["os"]
                facts["_os_conf"] = 20
            if m.get("version"):
                facts["os_version"] = m["version"] + (f".{m['build']}" if m.get("build") else "")
            if m.get("build"):
                facts["os_build"] = m["build"]
            if m.get("os_arch"):
                facts["arch"] = m["os_arch"]
            obs = Observation(kind="cs-metadata", subject=Subject(self_host=True), facts=facts, confidence=50,
                              summary=f"beacon {beacon_id}: {hostname} as {beacon.user}", line_no=e.line_no + line_offset)
            computer = r.observe(obs, ctx_subject(), sf.id, e.ts, compromised=True) or computer
            if computer:
                beacon.computer_id = computer.id
            counts["observations"] += 1
            elev = " (elevated)" if m.get("elevated") else ""
            new_event(e, "session", message=(
                f"New {beacon.session_type} {beacon_id} on {hostname} ({internal}) as {beacon.user}{elev} "
                f"in {beacon.process} pid {beacon.pid}; {beacon.os or ''} {beacon.arch or ''}").strip(),
                operator=None)
        elif e.type == "input":
            ev = new_event(e, "command", command=e.rest)
            if ev is None:
                continue
            last_cmd = ev
            if ev.output is None and cs.command_name(e.rest) not in cs.NO_OUTPUT_COMMANDS and ev not in pending:
                pending.append(ev)
        elif e.type == "task":
            if last_cmd is not None and not last_cmd.message and abs((e.ts - last_cmd.ts).total_seconds()) <= 5:
                last_cmd.message = e.rest
                last_cmd.mitre = sorted(set((last_cmd.mitre or []) + e.mitre))
            else:
                new_event(e, "task", message=e.rest, command=None)
        elif e.type in ("output", "error"):
            body = e.body if e.type == "output" else f"[error] {e.rest}\n{e.body}".strip()
            if not body.strip():
                continue
            idx = cs.pick_pending(list(pending), body, lambda ev: cs.command_name(ev.command or ""))
            if idx is not None:
                target = pending[idx]
                del pending[idx]
            else:
                target = last_cmd
            if target is None:
                new_event(e, e.type, output=body, message=e.rest or None)
                continue
            if body in (target.output or ""):
                continue
            target.output = (target.output + "\n" if target.output else "") + body
            cmdline = cs.normalize_command(target.command or "")
            for o in run_extractors(cmdline, body, {"self", "network"}):
                o.line_no = e.line_no + line_offset
                c = r.observe(o, ctx_subject() if o.subject.self_host else None, sf.id, e.ts,
                              compromised=o.subject.self_host)
                counts["observations"] += 1
                if c and o.subject.self_host and computer is None:
                    computer = c
                    beacon.computer_id = c.id
        elif e.type == "indicator":
            new_event(e, "indicator", message=e.rest, operator=last_cmd.operator if last_cmd else None)
        elif e.type == "checkin":
            pass
        else:
            new_event(e, e.type.replace(" ", "_"), message=(e.rest + ("\n" + e.body if e.body else "")).strip())
        if beacon.last_seen is None or e.ts > beacon.last_seen:
            beacon.last_seen = e.ts
        if computer and (computer.last_seen is None or e.ts > computer.last_seen):
            computer.last_seen = e.ts
    db.flush()
    return counts


def _process_events(db, eng, sf, r: Resolver, entries: list[cs.CSEntry], line_offset: int) -> dict:
    n = 0
    for e in entries:
        if e.operator:
            info = {"event_type": "chat", "operator": e.operator, "message": e.rest}
        else:
            info = cs.classify_event(e.rest if e.type == "event" else f"[{e.type}] {e.rest}")
        h = _hash("csev", sf.teamserver_id, e.ts.isoformat(), e.rest)
        if db.scalar(select(TimelineEvent.id).where(TimelineEvent.engagement_id == eng.id,
                                                    TimelineEvent.dedupe_hash == h)):
            continue
        comp = None
        if info["event_type"] == "initial_access":
            obs = Observation(kind="cs-initial", subject=Subject(self_host=True),
                              facts={"hostname": info["hostname"], "addresses": [{"ip": info["ip"]}]}, confidence=60,
                              summary=f"initial beacon from {info['user']}@{info['ip']} ({info['hostname']})",
                              line_no=e.line_no + line_offset)
            comp = r.observe(obs, Subject(hostname=info["hostname"], ips=[info["ip"]]), sf.id, e.ts, compromised=True)
        msg = info.get("message") or e.rest.lstrip("* ").strip()
        db.add(
            TimelineEvent(
                engagement_id=eng.id,
                computer_id=comp.id if comp else None,
                source_file_id=sf.id,
                ts=e.ts,
                ts_precision="exact",
                source="cobaltstrike",
                event_type=info["event_type"],
                operator=info.get("operator"),
                hostname=info.get("hostname"),
                ip=info.get("ip"),
                user=info.get("user"),
                message=msg,
                mitre=[],
                line_no=e.line_no + line_offset,
                dedupe_hash=h,
            )
        )
        db.flush()
        n += 1
    return {"entries": len(entries), "events": n}


# =========================================================================== drop directory
_inbox_sizes: dict[str, tuple[int, float]] = {}


def scan_inbox(db: Session) -> int:
    """Pick up files dropped in <data>/inbox/<engagement-slug>/[<operator>/]...

    A file is taken once its size has been stable across two scans. Timing
    files (``x.log.timing``) are paired with their typescript.
    """
    root = settings.inbox_dir
    if not root.exists():
        return 0
    taken = 0
    for eng_dir in root.iterdir():
        if not eng_dir.is_dir():
            continue
        eng = db.scalar(select(Engagement).where(Engagement.slug == eng_dir.name))
        if not eng:
            continue
        ready: list[Path] = []
        for p in eng_dir.rglob("*"):
            if not p.is_file() or p.name.startswith(".") or p.parent.name == "processed":
                continue
            if "processed" in p.relative_to(eng_dir).parts:
                continue
            st = p.stat()
            prev = _inbox_sizes.get(str(p))
            _inbox_sizes[str(p)] = (st.st_size, st.st_mtime)
            if prev and prev == (st.st_size, st.st_mtime):
                ready.append(p)
        # don't take a typescript before its timing file has settled (and vice versa)
        names = {p.name for p in ready}
        batch: list[tuple[str, bytes]] = []
        operators: dict[str, str | None] = {}
        for p in ready:
            low = p.name.lower()
            if not low.endswith(TIMING_SUFFIXES):
                sib = [p.parent / (p.name + s) for s in TIMING_SUFFIXES]
                if any(s.exists() and s.name not in names for s in sib):
                    continue
            rel = p.relative_to(eng_dir)
            operators[str(rel)] = rel.parts[0] if len(rel.parts) > 1 else None
            batch.append((str(rel), p.read_bytes()))
        files: list[tuple[str, bytes]] = []
        for name, data in batch:
            try:
                files.extend(expand_upload(name, data))
            except ValueError as e:
                log.warning("%s", e)
        for name, data, timing in pair_timing(files):
            op = operators.get(name) or (PurePosixPath(name).parts[0] if len(PurePosixPath(name).parts) > 1 else None)
            store_bytes(db, eng, name, data, "dropdir", op, None, timing=timing)
            taken += 1
        done = eng_dir / "processed" / datetime.now().strftime("%Y%m%d")
        for name, _ in batch:
            src = eng_dir / name
            dst = done / name
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(src), str(dst))
            _inbox_sizes.pop(str(src), None)
        db.commit()
    return taken


def process_pending(db: Session, limit: int = 20) -> int:
    ids = db.scalars(select(SourceFile.id).where(SourceFile.status == "pending")
                     .order_by(SourceFile.created_at, SourceFile.id).limit(limit)).all()
    n = 0
    for sid in ids:
        # claim atomically so multiple workers don't double-process
        from sqlalchemy import update

        res = db.execute(update(SourceFile).where(SourceFile.id == sid, SourceFile.status == "pending")
                         .values(status="processing"))
        db.commit()
        if res.rowcount != 1:
            continue
        sf = db.get(SourceFile, sid)
        process_source(db, sf)
        n += 1
    return n
