"""Parse typescript files produced by util-linux ``script``.

Steps:
  1. Read the header/footer for start/end time and terminal width.
  2. Replay each raw line through a tiny terminal emulator so that readline /
     zsh line editing (\\r, backspace, cursor moves, erase-line, colours) is
     collapsed into what the tester actually saw on screen.
  3. Detect shell prompts and split the session into command blocks
     (prompt + command + output).
  4. Work out where each command ran: on the tester's box, or inside a remote
     shell (ssh / evil-winrm / impacket *exec / meterpreter ...).
  5. Assign timestamps: from a timing file (``script -T``), from a timestamp in
     the prompt, or estimate from the session start.
"""
from __future__ import annotations

import bisect
import re
import shlex
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from dateutil import parser as dtparser

# --------------------------------------------------------------------------- emulator
_CSI = re.compile(r"\x1b\[([0-9;?<>=!]*)([ -/]*)([@-~])")
_OSC = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?")


def render_line(raw: str, width: int | None = None) -> str:
    """Collapse terminal control sequences in a single physical line."""
    buf: list[str] = []
    cur = 0
    i = 0
    n = len(raw)

    def row_start(c: int) -> int:
        if not width:
            return 0
        if c > 0 and c % width == 0:
            return c - width  # pending-wrap state: still on the filled row
        return (c // width) * width

    while i < n:
        ch = raw[i]
        if ch == "\x1b":
            m = _CSI.match(raw, i)
            if m:
                params, _inter, final = m.groups()
                nums = [int(p) for p in params.replace("?", "").split(";") if p.isdigit()]
                arg = nums[0] if nums else 0
                if final == "K":
                    if arg == 0:
                        del buf[cur:]
                    elif arg == 1:
                        for k in range(row_start(cur), min(cur + 1, len(buf))):
                            buf[k] = " "
                    else:
                        rs = row_start(cur)
                        del buf[rs:]
                elif final == "J":
                    if arg == 0:
                        del buf[cur:]
                    elif arg in (2, 3):
                        buf.clear()
                        cur = 0
                elif final == "D":
                    cur = max(0, cur - (arg or 1))
                elif final == "C":
                    cur += arg or 1
                elif final == "G":
                    cur = row_start(cur) + max(0, (arg or 1) - 1)
                elif final == "A" and width:
                    cur = max(0, cur - (arg or 1) * width)
                elif final == "P":
                    del buf[cur : cur + (arg or 1)]
                elif final == "@":
                    for _ in range(arg or 1):
                        buf.insert(min(cur, len(buf)), " ")
                elif final == "X":
                    for k in range(cur, min(cur + (arg or 1), len(buf))):
                        buf[k] = " "
                # colours (m), modes (h/l), etc. are ignored
                i = m.end()
                continue
            m = _OSC.match(raw, i)
            if m:
                i = m.end()
                continue
            # two/three byte escapes: ESC = , ESC > , ESC ( B ...
            if i + 1 < n and raw[i + 1] in "()*+":
                i += 3
            else:
                i += 2
            continue
        if ch == "\r":
            cur = row_start(cur)
        elif ch == "\b":
            cur = max(0, cur - 1)
        elif ch == "\t":
            nxt = (cur // 8 + 1) * 8
            while len(buf) < nxt:
                buf.append(" ")
            cur = nxt
        elif ord(ch) < 32 or ch == "\x7f":
            pass
        else:
            if cur < len(buf):
                buf[cur] = ch
            else:
                buf.extend(" " * (cur - len(buf)))
                buf.append(ch)
            cur += 1
        i += 1
    return "".join(buf).rstrip()


# --------------------------------------------------------------------------- header
_HDR = re.compile(r"^Script started on (?P<when>.+?)(?:\s+\[(?P<meta>[^\]]*)\])?\s*$")
_FTR = re.compile(r"^Script done on (?P<when>.+?)(?:\s+\[(?P<meta>[^\]]*)\])?\s*$")
_COLS = re.compile(r'COLUMNS="?(\d+)')


def _parse_dt(s: str, default_tz) -> datetime | None:
    try:
        dt = dtparser.parse(s, fuzzy=True)
    except (ValueError, OverflowError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=default_tz)
    return dt


# --------------------------------------------------------------------------- prompts
_TS_RE = re.compile(
    r"(?P<date>\d{4}-\d{2}-\d{2})?[ T_]?(?P<time>\d{1,2}:\d{2}:\d{2})(?:\s?(?P<ampm>[AaPp][Mm]))?"
)

_KALI_TOP = re.compile(
    r"┌──(?:\[[^\]]*\]─)?(?:\([^)]*\)─)*\((?P<user>[^㉿@)]+)[㉿@](?P<host>[^)]+)\)-\[(?P<cwd>[^\]]*)\]"
)
_KALI_BOTTOM = re.compile(r"^└─(?:\S*?)?(?P<sigil>[$#]) ?(?P<cmd>.*)$")

_PROMPTS: list[tuple[str, re.Pattern]] = [
    (
        "bash",
        re.compile(
            r"^(?:\[(?P<ts>[^\]]{5,40})\]\s*)?(?:\([^)]*\)\s*)?"
            r"(?P<user>[A-Za-z0-9_.\-]+)@(?P<host>[A-Za-z0-9_.\-]+):(?P<cwd>[~/][^\s$#]*)\s?[$#] ?(?P<cmd>.*)$"
        ),
    ),
    (
        "bash",
        re.compile(
            r"^(?:\[(?P<ts>[^\]]{5,40})\]\s*)?(?:\([^)]*\)\s*)?"
            r"\[(?P<user>[A-Za-z0-9_.\-]+)@(?P<host>[A-Za-z0-9_.\-]+) (?P<cwd>[^\]]*)\][$#] ?(?P<cmd>.*)$"
        ),
    ),
    ("bash", re.compile(r"^(?:ba|z|da)?sh-\d+(?:\.\d+)*[$#] (?P<cmd>.*)$")),
    ("winrm", re.compile(r"^\*Evil-WinRM\* PS (?P<cwd>[^>]*)> ?(?P<cmd>.*)$")),
    ("powershell", re.compile(r"^PS (?P<cwd>[A-Za-z]:\\[^>]*|[A-Za-z]+:[^>]*)> ?(?P<cmd>.*)$")),
    ("cmd", re.compile(r"^(?P<cwd>[A-Za-z]:\\[^<>|\"]*)>(?P<cmd>.*)$")),
    ("meterpreter", re.compile(r"^meterpreter > ?(?P<cmd>.*)$")),
    ("msf", re.compile(r"^msf\d*(?: [^>]*)?> ?(?P<cmd>.*)$")),
]

REMOTE_KINDS = {"winrm", "powershell", "cmd", "meterpreter"}


@dataclass
class Prompt:
    kind: str
    cmd: str
    user: str | None = None
    host: str | None = None
    cwd: str | None = None
    ts_text: str | None = None
    lines_used: int = 1  # Kali prompts span two lines


def _extra_prompts(extra: str) -> list[tuple[str, re.Pattern]]:
    out = []
    for line in (extra or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(("custom", re.compile(line)))
        except re.error:
            continue
    return out


def match_prompt(lines: list[str], i: int, extra: list[tuple[str, re.Pattern]]) -> Prompt | None:
    line = lines[i]
    # Kali / Parrot two-line zsh prompt
    top = _KALI_TOP.search(line)
    if top and i + 1 < len(lines):
        bot = _KALI_BOTTOM.match(lines[i + 1])
        if bot:
            ts = _TS_RE.search(line[top.end():]) or _TS_RE.search(line[: top.start()])
            return Prompt(
                kind="bash",
                cmd=bot.group("cmd").strip(),
                user=top.group("user"),
                host=top.group("host"),
                cwd=top.group("cwd"),
                ts_text=ts.group(0) if ts else None,
                lines_used=2,
            )
    for kind, rx in extra + _PROMPTS:
        m = rx.match(line)
        if not m:
            continue
        gd = m.groupdict()
        cmd = (gd.get("cmd") or "").strip()
        return Prompt(
            kind=kind if kind != "custom" else ("bash" if gd.get("host") else "custom"),
            cmd=cmd,
            user=gd.get("user"),
            host=gd.get("host"),
            cwd=gd.get("cwd"),
            ts_text=gd.get("ts"),
        )
    return None


# --------------------------------------------------------------------------- remote targets
_SSH_ARG_OPTS = set("BbcDEeFIiJLlmOoPpQRSWw")
_IMPACKET = re.compile(r"^(?:impacket-)?(psexec|wmiexec|smbexec|atexec|dcomexec|mssqlclient)(?:\.py)?$")
_WRAPPERS = {"sudo", "proxychains", "proxychains4", "torsocks", "time", "nohup", "rlwrap", "exec"}


def connect_target(cmd: str) -> str | None:
    """If ``cmd`` opens an interactive shell on another host, return that host."""
    try:
        argv = shlex.split(cmd, posix=True)
    except ValueError:
        argv = cmd.split()
    while argv and (argv[0] in _WRAPPERS or argv[0].startswith("-") or "=" in argv[0]):
        argv = argv[1:]
    if not argv:
        return None
    prog = argv[0].rsplit("/", 1)[-1]
    args = argv[1:]
    if prog in ("ssh", "sshpass"):
        if prog == "sshpass":
            # sshpass -p pw ssh user@host
            while args and args[0] != "ssh":
                args = args[1:]
            args = args[1:]
        skip = False
        for a in args:
            if skip:
                skip = False
                continue
            if a.startswith("-"):
                if len(a) == 2 and a[1] in _SSH_ARG_OPTS:
                    skip = True
                continue
            return a.rsplit("@", 1)[-1]
        return None
    if prog in ("evil-winrm", "evil-winrm.rb"):
        for j, a in enumerate(args):
            if a in ("-i", "--ip") and j + 1 < len(args):
                return args[j + 1]
        return None
    if _IMPACKET.match(prog):
        positional = [a for a in args if not a.startswith("-")]
        for a in positional:
            if "@" in a:
                return a.rsplit("@", 1)[-1]
        return positional[-1] if positional else None
    return None


# --------------------------------------------------------------------------- timing file
class TimingMap:
    """Maps byte offsets in the typescript body to wall-clock time."""

    def __init__(self, timing_text: str, start: datetime):
        self.offsets: list[int] = []
        self.times: list[float] = []
        off = 0
        t = 0.0
        for line in timing_text.splitlines():
            parts = line.split()
            if not parts:
                continue
            try:
                if parts[0] in ("O", "I", "H", "S"):
                    if parts[0] != "O" or len(parts) < 3:
                        if parts[0] == "I" and len(parts) >= 2:
                            t += float(parts[1])
                        continue
                    delay, nbytes = float(parts[1]), int(parts[2])
                else:
                    delay, nbytes = float(parts[0]), int(parts[1])
            except ValueError:
                continue
            t += delay
            self.offsets.append(off)
            self.times.append(t)
            off += nbytes
        self.start = start

    def at(self, byte_offset: int) -> datetime | None:
        if not self.offsets:
            return None
        idx = bisect.bisect_right(self.offsets, byte_offset) - 1
        idx = max(0, idx)
        return self.start + timedelta(seconds=self.times[idx])


# --------------------------------------------------------------------------- main parser
@dataclass
class CommandBlock:
    line_no: int
    prompt_kind: str
    shell_user: str | None
    shell_host: str | None
    cwd: str | None
    command: str
    output: str
    location: str  # local | remote
    target: str | None  # ssh/winrm/... destination when remote
    ts: datetime | None
    ts_precision: str | None  # exact | prompt | estimated


@dataclass
class TerminalLog:
    started: datetime | None
    ended: datetime | None
    home_host: str | None
    width: int | None
    commands: list[CommandBlock] = field(default_factory=list)


def parse_script_log(
    raw: bytes,
    timing: str | None = None,
    extra_prompt_regex: str = "",
    operator_hosts: list[str] | None = None,
    default_tz=timezone.utc,
) -> TerminalLog:
    raw_lines = raw.split(b"\n")
    # byte offset (relative to body start) for each physical line
    started = ended = None
    width = None
    tz = default_tz
    body_start_idx = 0
    if raw_lines and raw_lines[0].startswith(b"Script started on"):
        hdr = raw_lines[0].decode("utf-8", "replace").strip()
        m = _HDR.match(hdr)
        if m:
            started = _parse_dt(m.group("when"), default_tz)
            if started and started.tzinfo:
                tz = started.tzinfo
            cm = _COLS.search(m.group("meta") or "")
            width = int(cm.group(1)) if cm else None
        body_start_idx = 1

    offsets: list[int] = []
    text_lines: list[str] = []
    off = 0
    for idx, bl in enumerate(raw_lines):
        if idx < body_start_idx:
            continue
        s = bl.decode("utf-8", "replace")
        offsets.append(off)
        off += len(bl) + 1
        text_lines.append(render_line(s, width))

    # footer
    for j in range(len(text_lines) - 1, max(-1, len(text_lines) - 4), -1):
        fm = _FTR.match(text_lines[j].strip())
        if fm:
            ended = _parse_dt(fm.group("when"), tz)
            text_lines = text_lines[:j]
            offsets = offsets[:j]
            break

    tmap = TimingMap(timing, started) if (timing and started) else None
    extra = _extra_prompts(extra_prompt_regex)
    op_hosts = {h.lower() for h in (operator_hosts or [])}

    # ---- find prompts
    prompts: list[tuple[int, Prompt]] = []
    i = 0
    while i < len(text_lines):
        p = match_prompt(text_lines, i, extra)
        if p:
            prompts.append((i, p))
            i += p.lines_used
        else:
            i += 1

    home_host = None
    for _, p in prompts:
        if p.kind == "bash" and p.host:
            home_host = p.host
            break

    log = TerminalLog(started=started, ended=ended, home_host=home_host, width=width)
    pending_target: str | None = None
    last_ts: datetime | None = started

    for k, (li, p) in enumerate(prompts):
        out_start = li + p.lines_used
        out_end = prompts[k + 1][0] if k + 1 < len(prompts) else len(text_lines)
        output = "\n".join(text_lines[out_start:out_end]).strip("\n")

        # where did this run?
        is_local_prompt = p.kind in ("bash", "msf", "custom") and (
            p.host is None
            or p.host == home_host
            or p.host.lower() in op_hosts
        )
        if p.kind == "msf":
            is_local_prompt = True
        if is_local_prompt:
            location, target = "local", None
        elif p.kind == "bash":
            location, target = "remote", pending_target or p.host
        else:  # windows-ish or meterpreter shells
            location, target = "remote", pending_target

        if not p.cmd:
            if is_local_prompt:
                pending_target = None
            continue

        nt = connect_target(p.cmd)
        if nt:
            pending_target = nt
        elif is_local_prompt:
            pending_target = None

        # timestamp
        ts, prec = None, None
        if tmap:
            # The command line is echoed after the prompt; the time the prompt
            # line finished (Enter pressed) is the end of that physical line.
            line_idx = li + p.lines_used - 1
            end_off = offsets[line_idx + 1] - 1 if line_idx + 1 < len(offsets) else offsets[line_idx]
            ts, prec = tmap.at(end_off), "exact"
        elif p.ts_text:
            ts = _ts_from_prompt(p.ts_text, last_ts or started, tz)
            prec = "prompt" if ts else None
        if ts is None and started:
            ts, prec = last_ts or started, "estimated"
        if ts and (last_ts is None or ts >= last_ts):
            last_ts = ts

        log.commands.append(
            CommandBlock(
                line_no=li + 1 + body_start_idx,
                prompt_kind=p.kind,
                shell_user=p.user,
                shell_host=p.host,
                cwd=p.cwd,
                command=p.cmd,
                output=output,
                location=location,
                target=target,
                ts=ts,
                ts_precision=prec,
            )
        )
    return log


def _ts_from_prompt(text: str, ref: datetime | None, tz) -> datetime | None:
    m = _TS_RE.search(text)
    if not m:
        return None
    try:
        if m.group("date"):
            dt = dtparser.parse(f"{m.group('date')} {m.group('time')} {m.group('ampm') or ''}".strip())
        else:
            base = ref or datetime.now(tz)
            t = dtparser.parse(f"{m.group('time')} {m.group('ampm') or ''}".strip())
            dt = datetime.combine(base.astimezone(tz).date(), t.time())
            dt = dt.replace(tzinfo=tz)
            if ref and dt < ref - timedelta(hours=1):
                dt += timedelta(days=1)  # rolled past midnight
            return dt
    except (ValueError, OverflowError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=tz)
    return dt
