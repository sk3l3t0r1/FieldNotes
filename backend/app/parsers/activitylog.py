"""Parse an operator activity / deconfliction log exported from OneNote, Excel
or any spreadsheet as CSV or tab-separated text.

Expected columns (order-independent, header names matched loosely):

    start time, end time, source ip, destination ip, command,
    operator, success, deconflicted, notes

Only a start time plus one of command/notes is required; everything else is
optional. The parser is forgiving about header spelling ("Start Time",
"start_time", "Start") and about the delimiter (comma or tab), because a table
copied straight out of OneNote arrives tab-separated.
"""
from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

from dateutil import parser as dtparser

# Each canonical field maps to the header spellings that resolve to it.
_FIELD_ALIASES: dict[str, set[str]] = {
    "start": {"starttime", "start", "startts", "begin", "begintime", "timestamp", "time", "date", "datetime", "startdate"},
    "end": {"endtime", "end", "endts", "finish", "finishtime", "stop", "stoptime"},
    "source_ip": {"sourceip", "srcip", "source", "src", "sourcehost", "from", "attackerip", "redirectorip"},
    "dest_ip": {"destinationip", "destip", "dstip", "dest", "dst", "destination", "target", "targetip", "targethost", "to", "victimip"},
    "command": {"command", "cmd", "action", "activity", "tool", "technique", "commandrun"},
    "operator": {"operator", "op", "tester", "user", "analyst", "who", "initials"},
    "success": {"success", "successful", "result", "outcome", "status"},
    "deconflicted": {"deconflicted", "decona", "deconfliction", "decon", "deconflict"},
    "notes": {"notes", "note", "comment", "comments", "description", "details", "remarks"},
}


def _norm(h: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (h or "").lower())


def _header_map(headers: list[str]) -> dict[int, str]:
    """Map each column index to a canonical field name (unknown columns dropped)."""
    out: dict[int, str] = {}
    for i, h in enumerate(headers):
        n = _norm(h)
        for field_name, aliases in _FIELD_ALIASES.items():
            if n in aliases and field_name not in out.values():
                out[i] = field_name
                break
    return out


def looks_like_activity_log(text: str) -> bool:
    delim = _sniff(text)
    first = text.splitlines()[0] if text.splitlines() else ""
    cols = _header_map(next(csv.reader([first], delimiter=delim), []))
    fields = set(cols.values())
    # Distinguished from a terminal command CSV by its own columns: an operator,
    # a deconfliction flag, or a notes column (a terminal CSV has none of these).
    return "start" in fields and bool(fields & {"operator", "deconflicted", "notes"})


def _sniff(text: str) -> str:
    head = "\n".join(text.splitlines()[:5])
    # OneNote tables paste as TSV; spreadsheets export CSV. Pick whichever the
    # header line has more of.
    first = head.splitlines()[0] if head.splitlines() else ""
    return "\t" if first.count("\t") >= first.count(",") and "\t" in first else ","


def _truthy(v: str | None) -> bool | None:
    if not v:
        return None
    s = v.strip().lower()
    if s in ("y", "yes", "true", "1", "success", "successful", "ok", "pass", "passed", "x", "✓"):
        return True
    if s in ("n", "no", "false", "0", "fail", "failed", "unsuccessful", "-"):
        return False
    return None


@dataclass
class ActivityRow:
    start: datetime
    line_no: int
    end: datetime | None = None
    source_ip: str | None = None
    dest_ip: str | None = None
    command: str | None = None
    operator: str | None = None
    success: bool | None = None
    deconflicted: bool | None = None
    notes: str | None = None
    raw: dict = field(default_factory=dict)


@dataclass
class ActivityLog:
    rows: list[ActivityRow] = field(default_factory=list)
    skipped: int = 0
    warnings: list[str] = field(default_factory=list)


# Two different reference dates: if parsing with each yields the same date, the
# string pinned the date itself; if they differ, it was time-only and took the
# default (so we supply our own base date instead of "today").
_REF_A = datetime(2001, 1, 2)
_REF_B = datetime(2002, 3, 4)


def _parse_dt(s: str | None, base_date=None, default_tz=timezone.utc) -> tuple[datetime, bool] | None:
    """Returns (utc_datetime, had_date). Times are assumed UTC unless the cell
    states an offset. Time-only cells use ``base_date`` for the date part."""
    if not s or not s.strip():
        return None
    s = s.strip()
    try:
        a = dtparser.parse(s, default=_REF_A)
        b = dtparser.parse(s, default=_REF_B)
    except (ValueError, OverflowError, TypeError):
        return None
    had_date = a.date() == b.date()
    dt = a
    if not had_date and base_date is not None:
        dt = dt.replace(year=base_date.year, month=base_date.month, day=base_date.day)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=default_tz)
    return dt.astimezone(timezone.utc), had_date


def parse_activity_log(text: str, base_date=None, default_tz=timezone.utc) -> ActivityLog:
    text = text.lstrip("\ufeff")  # strip a BOM that Excel likes to add
    delim = _sniff(text)
    reader = list(csv.reader(io.StringIO(text), delimiter=delim))
    log = ActivityLog()
    if not reader:
        return log
    cols = _header_map(reader[0])
    if "start" not in cols.values():
        log.warnings.append("No recognisable 'start time' column; nothing imported.")
        return log

    running_date = base_date  # last full date seen; seeds time-only rows
    for n, row in enumerate(reader[1:], start=2):
        if not any(cell.strip() for cell in row):
            continue
        rec: dict[str, str] = {}
        for i, cell in enumerate(row):
            fld = cols.get(i)
            if fld:
                rec[fld] = cell.strip()
        parsed = _parse_dt(rec.get("start"), running_date, default_tz)
        if parsed is None:
            log.skipped += 1
            continue
        start, had_date = parsed
        if had_date:
            running_date = start.date()  # carry this date forward to later time-only rows
        elif base_date is None and running_date is None:
            today = datetime.now(timezone.utc).date()
            start = start.replace(year=today.year, month=today.month, day=today.day)
            log.warnings.append(f"Row {n}: start time has no date and the engagement has no start date; used today ({today}). Set the engagement start date and reparse to fix.")
        if not (rec.get("command") or rec.get("notes") or rec.get("dest_ip")):
            log.skipped += 1
            continue
        end_parsed = _parse_dt(rec.get("end"), running_date, default_tz)
        log.rows.append(
            ActivityRow(
                start=start,
                end=end_parsed[0] if end_parsed else None,
                source_ip=rec.get("source_ip") or None,
                dest_ip=rec.get("dest_ip") or None,
                command=rec.get("command") or None,
                operator=rec.get("operator") or None,
                success=_truthy(rec.get("success")),
                deconflicted=_truthy(rec.get("deconflicted")),
                notes=rec.get("notes") or None,
                line_no=n,
                raw=rec,
            )
        )
    return log
