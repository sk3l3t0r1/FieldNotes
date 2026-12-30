"""Parse Cobalt Strike team server logs.

Layout on the team server (``<cs>/logs``)::

    logs/
      261209/                    <- YYMMDD (gives us the year)
        events.log               <- operator joins, initial beacons, chat
        downloads.log
        10.10.20.15/             <- beacon's internal IP
          beacon_1234567.log     <- per-session log
          ssh_7654321.log
          keystrokes/  screenshots/

Each entry starts with ``MM/DD HH:MM:SS [TZ] [type] ...``; multi-line output
continues until the next entry header.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import PurePosixPath
from zoneinfo import ZoneInfo

_ENTRY = re.compile(
    r"^(?P<mon>\d{2})/(?P<day>\d{2}) (?P<time>\d{2}:\d{2}:\d{2})(?: (?P<tz>[A-Z]{2,5}))? "
    r"(?:\[(?P<type>[a-z][a-z _]*)\] ?)?(?P<rest>.*)$"
)
_DATE_DIR = re.compile(r"^(\d{2})(\d{2})(\d{2})$")
_IP_DIR = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$|^[0-9a-fA-F:]+:[0-9a-fA-F:]*$")
_SESSION_FILE = re.compile(r"^(beacon|ssh)_(\d+)\.log$")
_MITRE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_OPERATOR = re.compile(r"^<(?P<op>[^>]+)>\s?(?P<rest>.*)$")


@dataclass
class PathInfo:
    year: int | None = None
    date_dir: datetime | None = None
    ip: str | None = None
    session_type: str | None = None  # beacon | ssh
    beacon_id: str | None = None
    file_kind: str = "cs_other"  # cs_beacon | cs_events | cs_other


def path_info(path: str) -> PathInfo:
    p = PurePosixPath(path.replace("\\", "/"))
    info = PathInfo()
    for part in p.parts:
        m = _DATE_DIR.match(part)
        if m:
            yy, mm, dd = (int(x) for x in m.groups())
            if 1 <= mm <= 12 and 1 <= dd <= 31:
                info.year = 2000 + yy
                info.date_dir = datetime(info.year, mm, dd)
    if len(p.parts) >= 2 and _IP_DIR.match(p.parts[-2]):
        info.ip = p.parts[-2]
    m = _SESSION_FILE.match(p.name)
    if m:
        info.session_type, info.beacon_id = m.group(1), m.group(2)
        info.file_kind = "cs_beacon"
    elif p.name == "events.log":
        info.file_kind = "cs_events"
    return info


@dataclass
class CSEntry:
    ts: datetime
    type: str  # metadata | input | task | checkin | output | error | indicator | note | event | ...
    rest: str
    body: str
    line_no: int
    operator: str | None = None
    mitre: list[str] = field(default_factory=list)
    meta: dict = field(default_factory=dict)


def _tz(name: str | None, fallback: str):
    name = name or fallback or "UTC"
    if name.upper() in ("UTC", "GMT", "Z"):
        return timezone.utc
    try:
        return ZoneInfo(name)
    except Exception:  # noqa: BLE001 - unknown abbreviations (EST etc.)
        try:
            return ZoneInfo(fallback)
        except Exception:  # noqa: BLE001
            return timezone.utc


def _mk_ts(mon: int, day: int, time_s: str, info: PathInfo, tzinfo) -> datetime:
    year = info.year or datetime.now(timezone.utc).year
    hh, mi, ss = (int(x) for x in time_s.split(":"))
    try:
        dt = datetime(year, mon, day, hh, mi, ss)
    except ValueError:  # 02/29 in a non-leap guess
        dt = datetime(year, mon, min(day, 28), hh, mi, ss)
    if info.date_dir and dt < info.date_dir - timedelta(days=180):
        dt = dt.replace(year=year + 1)
    if info.year is None and dt > datetime.now() + timedelta(days=2):
        dt = dt.replace(year=year - 1)
    return dt.replace(tzinfo=tzinfo)


def split_entries(text: str) -> list[tuple[int, re.Match, list[str]]]:
    """Return (line_no, header_match, continuation_lines) for each entry."""
    entries: list[tuple[int, re.Match, list[str]]] = []
    for no, line in enumerate(text.splitlines(), start=1):
        m = _ENTRY.match(line)
        if m:
            entries.append((no, m, []))
        elif entries:
            entries[-1][2].append(line)
    return entries


def complete_prefix_length(text: str) -> int:
    """Length of ``text`` that contains only complete entries.

    Everything before the start of the last entry header is complete; the last
    entry might still be receiving output, so the collector holds it back until
    the file stops growing.
    """
    last = None
    pos = 0
    for line in text.splitlines(keepends=True):
        if _ENTRY.match(line):
            last = pos
        pos += len(line)
    return last if last is not None else 0


def parse_metadata(rest: str) -> dict:
    out: dict = {}
    parts = [p.strip() for p in rest.split(";")]
    if parts:
        m = re.match(r"^(\S+)\s*(<-|->)\s*(\S+)", parts[0])
        if m:
            out["ip_a"], out["ip_b"] = m.group(1), m.group(3)
            parts = parts[1:]
    for p in parts:
        if ":" not in p:
            continue
        k, v = p.split(":", 1)
        out[k.strip().lower().replace(" ", "_")] = v.strip()
    if "user" in out and out["user"].endswith("*"):
        out["user"] = out["user"].rstrip(" *")
        out["elevated"] = True
    arch = out.get("beacon_arch", "")
    m = re.match(r"(\w+)(?:\s*\((\w+)\))?", arch)
    if m:
        out["process_arch"] = m.group(1)
        out["os_arch"] = m.group(2) or m.group(1)
    return out


def parse_log(text: str, path: str, log_timezone: str = "UTC") -> tuple[PathInfo, list[CSEntry]]:
    info = path_info(path)
    entries: list[CSEntry] = []
    for no, m, cont in split_entries(text):
        tzinfo = _tz(m.group("tz"), log_timezone)
        ts = _mk_ts(int(m.group("mon")), int(m.group("day")), m.group("time"), info, tzinfo)
        etype = (m.group("type") or "event").strip()
        rest = m.group("rest") or ""
        body_lines = list(cont)
        while body_lines and not body_lines[-1].strip():
            body_lines.pop()
        if body_lines and body_lines[0].strip().lower() in ("received output:", "received output"):
            body_lines = body_lines[1:]
        if etype == "output" and rest.strip().lower().startswith("received output"):
            rest = ""
        e = CSEntry(ts=ts, type=etype, rest=rest, body="\n".join(body_lines), line_no=no)
        om = _OPERATOR.match(rest)
        if om and etype in ("input", "event", "note"):
            e.operator = om.group("op")
            e.rest = om.group("rest")
        if etype == "task":
            tm = re.match(r"^<([^>]*)>\s*(.*)$", rest)
            if tm and _MITRE.search(tm.group(1)):
                e.mitre = _MITRE.findall(tm.group(1))
                e.rest = tm.group(2)
            else:
                e.mitre = _MITRE.findall(rest)
        if etype == "metadata":
            e.meta = parse_metadata(rest)
        entries.append(e)
    return info, entries


# -------------------------------------------------------------------- events.log
_INITIAL = re.compile(
    r"^\*\*\* initial (?P<kind>beacon|ssh session|session) from (?P<user>.+?)@(?P<ip>\S+) \((?P<host>[^)]*)\)"
)
_JOIN = re.compile(r"^\*\*\* (?P<op>\S+) has (?P<what>joined|quit)")


def classify_event(rest: str) -> dict:
    m = _INITIAL.match(rest)
    if m:
        user = m.group("user").rstrip(" *")
        return {
            "event_type": "initial_access",
            "user": user,
            "ip": m.group("ip"),
            "hostname": m.group("host"),
            "elevated": m.group("user").endswith("*"),
        }
    m = _JOIN.match(rest)
    if m:
        return {"event_type": "operator_" + m.group("what"), "operator": m.group("op")}
    om = _OPERATOR.match(rest)
    if om:
        return {"event_type": "chat", "operator": om.group("op"), "message": om.group("rest")}
    return {"event_type": "event", "message": rest.lstrip("* ").strip()}


# Commands that never produce output: don't let them swallow the next output.
NO_OUTPUT_COMMANDS = {
    "sleep", "jitter", "note", "clear", "exit", "mode", "ppid", "spawnto", "blockdlls",
    "argue", "checkin", "cancel", "link", "unlink", "connect", "socks", "rportfwd",
    "rportfwd_local", "spawn", "inject", "dllinject", "shspawn", "shinject", "jobkill",
    "kill", "rev2self", "token-store", "data-store", "syscall-method", "beacon_gate",
    "upload", "cd", "rm", "mkdir", "cp", "mv", "timestomp", "kerberos_ticket_purge",
    "kerberos_ticket_use", "covertvpn", "browserpivot",
}

# Output fingerprints for commands whose output is recognisable. Used to pair
# output with the right command when several tasks are queued at once.
OUTPUT_SIGNATURES: dict[str, re.Pattern] = {
    "ps": re.compile(r"Process List|^\s*PID\s+PPID\s+Name", re.M),
    "portscan": re.compile(r"Scanner module|^\d+\.\d+\.\d+\.\d+:\d+", re.M),
    "ls": re.compile(r"Size\s+Type\s+Last Modified|\[\*\] Listing:", re.M),
    "pwd": re.compile(r"^Current directory is", re.M),
    "jump": re.compile(r"Started service|beacon|pipe|winrm", re.I),
    "net": re.compile(r"Computer|Server Name|Users for|Group|Session|Share", re.I),
    "hashdump": re.compile(r"^[^:\n]+:\d+:[0-9a-f]{32}:[0-9a-f]{32}", re.M | re.I),
    "logonpasswords": re.compile(r"mimikatz|Authentication Id|msv", re.I),
    "screenshot": re.compile(r"screenshot", re.I),
    "getuid": re.compile(r"You are ", re.I),
}


def pick_pending(pending: list, output: str, name_of) -> int | None:
    """Index of the pending command most likely to own ``output``.

    Prefer the oldest pending command whose known signature matches; otherwise
    the oldest pending command that has no signature, or whose signature does
    not contradict the output. Falls back to FIFO.
    """
    if not pending:
        return None
    for i, ev in enumerate(pending):
        sig = OUTPUT_SIGNATURES.get(name_of(ev))
        if sig and sig.search(output):
            return i
    for i, ev in enumerate(pending):
        if name_of(ev) not in OUTPUT_SIGNATURES:
            return i
    return 0


def command_name(cmd: str) -> str:
    return (cmd.strip().split(None, 1) or [""])[0].lower()


def normalize_command(cmd: str) -> str:
    """Strip Cobalt Strike execution wrappers so extractors see the real command."""
    c = cmd.strip()
    for prefix in ("shell ", "run ", "powershell ", "powerpick ", "execute ", "psinject "):
        if c.lower().startswith(prefix):
            c = c[len(prefix):]
            if prefix == "psinject ":
                c = c.split(None, 2)[-1] if len(c.split(None, 2)) == 3 else c
            break
    if c.lower().startswith("cmd /c "):
        c = c[7:]
    return c.strip()
