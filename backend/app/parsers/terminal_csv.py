"""Parse a terminal command log supplied as CSV/TSV instead of a raw ``script``
typescript.

Expected columns (order-independent, header spelling matched loosely):

    start_time, end_time, source_ip/hostname, destination, username, command, status

Each row is one command: when it ran, where it was launched from, the host it
ran against, the account used, the command text, and whether it succeeded. Rows
become Terminal-command records and timeline events, linked to the destination
host when that host is known.

Times are assumed UTC (a bare time uses the engagement's date), consistent with
the activity-log importer.
"""
from __future__ import annotations

import csv
import io
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .activitylog import _norm, _parse_dt, _sniff

_FIELD_ALIASES: dict[str, set[str]] = {
    "start": {"starttime", "start", "startts", "begin", "begintime", "timestamp", "time", "date", "datetime", "startdate"},
    "end": {"endtime", "end", "endts", "finish", "finishtime", "stop", "stoptime", "completed"},
    "source": {"sourceiphostname", "sourceip", "source", "src", "srcip", "sourcehost", "srchost", "from", "origin", "attacker", "attackerip", "jumpbox"},
    "dest": {"destination", "destinationip", "dest", "dst", "dstip", "destip", "target", "targetip", "targethost", "host", "remotehost", "on", "to"},
    "username": {"username", "user", "account", "useraccount", "runas", "context", "identity", "login"},
    "command": {"command", "cmd", "action", "commandrun", "commandline", "cmdline", "input"},
    "status": {"status", "result", "outcome", "success", "successful", "state"},
}


# Column order for a headerless file (your tool exports rows with no header line).
POSITIONAL = ["start", "end", "source", "dest", "username", "command", "status"]
# Destination values that mean "ran on the operator's own box" - no host to link.
LOCAL_DEST = {"local", "localhost", "127.0.0.1", "-", "n/a", "none", "self", ""}


def _is_data_row(fields: list[str]) -> bool:
    """A headerless first line: begins with a timestamp and has enough columns."""
    return len(fields) >= 6 and _parse_dt(fields[0]) is not None


def _header_map(headers: list[str]) -> dict[int, str]:
    out: dict[int, str] = {}
    for i, h in enumerate(headers):
        n = _norm(h)
        for fld, aliases in _FIELD_ALIASES.items():
            if n in aliases and fld not in out.values():
                out[i] = fld
                break
    return out


def looks_like_terminal_csv(text: str) -> bool:
    lines = text.lstrip("\ufeff").splitlines()
    if not lines:
        return False
    delim = _sniff(text)
    first = next(csv.reader([lines[0]], delimiter=delim), [])
    if "deconflicted" in _norm(lines[0]):
        return False  # that is an activity/deconfliction log, not a terminal CSV
    cols = set(_header_map(first).values())
    if "start" in cols and "command" in cols and "dest" in cols and bool(cols & {"username", "status", "source"}):
        return True
    # Headerless export: the first line is already a data row in the fixed order.
    return _is_data_row(first)


_OK = {"success", "successful", "ok", "pass", "passed", "done", "complete", "completed", "0", "true", "yes", "y"}
_FAIL = {"fail", "failed", "failure", "error", "err", "denied", "blocked", "unsuccessful", "false", "no", "n"}


def normalize_status(v: str | None) -> tuple[str | None, bool | None]:
    """Return (display_text, ok) where ok is True/False/None."""
    if not v or not v.strip():
        return None, None
    s = v.strip()
    low = s.lower()
    if low in _OK:
        return s, True
    if low in _FAIL:
        return s, False
    return s, None  # keep unusual statuses verbatim, no success verdict


@dataclass
class TerminalRow:
    start: datetime
    line_no: int
    end: datetime | None = None
    source: str | None = None
    dest: str | None = None
    username: str | None = None
    command: str | None = None
    status: str | None = None
    ok: bool | None = None
    raw: dict = field(default_factory=dict)


@dataclass
class TerminalCsvLog:
    rows: list[TerminalRow] = field(default_factory=list)
    skipped: int = 0
    warnings: list[str] = field(default_factory=list)


def parse_terminal_csv(text: str, base_date=None, default_tz=timezone.utc) -> TerminalCsvLog:
    text = text.lstrip("\ufeff")
    delim = _sniff(text)
    reader = list(csv.reader(io.StringIO(text), delimiter=delim))
    log = TerminalCsvLog()
    if not reader:
        return log
    cols = _header_map(reader[0])
    if "start" in cols.values() and "command" in cols.values():
        data_rows = reader[1:]
        first_line_no = 2
    elif _is_data_row(reader[0]):
        # No header row: map columns by position in the fixed export order.
        cols = {i: POSITIONAL[i] for i in range(min(len(reader[0]), len(POSITIONAL)))}
        data_rows = reader
        first_line_no = 1
    else:
        log.warnings.append("No usable columns. Provide a header row with start-time and command, "
                            "or rows beginning with a timestamp in the order "
                            "start,end,source,destination,username,command,status.")
        return log

    running_date = base_date
    for n, row in enumerate(data_rows, start=first_line_no):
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
            running_date = start.date()
        elif base_date is None and running_date is None:
            today = datetime.now(timezone.utc).date()
            start = start.replace(year=today.year, month=today.month, day=today.day)
            log.warnings.append(f"Row {n}: start time has no date and the engagement has no start date; used today ({today}).")
        if not rec.get("command"):
            log.skipped += 1
            continue
        end_parsed = _parse_dt(rec.get("end"), running_date, default_tz)
        status_text, ok = normalize_status(rec.get("status"))
        log.rows.append(
            TerminalRow(
                start=start,
                end=end_parsed[0] if end_parsed else None,
                source=rec.get("source") or None,
                dest=rec.get("dest") or None,
                username=rec.get("username") or None,
                command=rec.get("command") or None,
                status=status_text,
                ok=ok,
                line_no=n,
                raw=rec,
            )
        )
    return log
