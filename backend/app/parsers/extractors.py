"""Turn command output into facts about computers.

Two scopes:
  * ``self``    - output describes the machine the command ran on
                  (ipconfig, systeminfo, tasklist, ps, uname, installed software...).
  * ``network`` - output describes *other* machines (nmap, nxc/crackmapexec,
                  Cobalt Strike portscan, ARP tables).

Each extractor decides from the command and/or the shape of the output whether
it applies, so wrappers (``shell``, ``powershell``, ``proxychains``...) and
unusual invocations still work. Add new extractors with the ``@extractor``
decorator.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass

from .types import Observation, Subject


# =========================================================================== helpers
def norm_mac(s: str | None) -> str | None:
    if not s:
        return None
    h = re.sub(r"[^0-9a-fA-F]", "", s)
    if len(h) != 12:
        return None
    h = h.lower()
    if h in ("000000000000", "ffffffffffff") or h.startswith("01005e") or h.startswith("3333"):
        return None
    return ":".join(h[i : i + 2] for i in range(0, 12, 2))


def useful_ip(s: str | None) -> str | None:
    if not s:
        return None
    s = s.strip().split("%")[0].split("(")[0].strip()
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return None
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local:
        return None
    if isinstance(ip, ipaddress.IPv4Address) and str(ip).endswith(".255"):
        return None
    return str(ip)


def split_host(name: str | None) -> tuple[str | None, str | None, str | None]:
    """'DC01.corp.local' -> ('DC01', 'dc01.corp.local', 'corp.local')."""
    if not name:
        return None, None, None
    name = name.strip().rstrip(".").strip("\x00")
    if not name or useful_ip(name):
        return None, None, None
    if "." in name:
        short, dom = name.split(".", 1)
        return short, name.lower(), dom.lower()
    return name, None, None


def dashed_columns(sep_line: str, char: str) -> list[tuple[int, int | None]]:
    spans = [(m.start(), m.end()) for m in re.finditer(re.escape(char) + "+", sep_line)]
    cols: list[tuple[int, int | None]] = []
    for i, (s, _e) in enumerate(spans):
        nxt = spans[i + 1][0] if i + 1 < len(spans) else None
        cols.append((s, nxt))
    return cols


def slice_row(line: str, cols: list[tuple[int, int | None]]) -> list[str]:
    return [line[s:e].strip() if e is not None else line[s:].strip() for s, e in cols]


def parse_dashed_table(lines: list[str], char: str = "-") -> list[dict[str, str]]:
    """Header line followed by a line of ---- / ==== runs, then rows."""
    rows: list[dict[str, str]] = []
    for i in range(1, len(lines)):
        sep = lines[i]
        if sep.strip() and set(sep.strip()) <= {char, " "} and sep.count(char) >= 3:
            cols = dashed_columns(sep, char)
            header = slice_row(lines[i - 1].ljust(len(sep)), cols)
            for row in lines[i + 1 :]:
                if not row.strip():
                    if rows:
                        break
                    continue
                vals = slice_row(row, cols)
                rows.append(dict(zip(header, vals)))
            break
    return rows


def kv_lines(text: str, sep: str = ":") -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        if sep in line:
            k, v = line.split(sep, 1)
            k = k.strip()
            if k and k not in out:
                out[k] = v.strip()
    return out


def list_blocks(text: str) -> list[dict[str, str]]:
    """PowerShell Format-List style output: 'Key : value' blocks split by blank lines."""
    blocks: list[dict[str, str]] = []
    cur: dict[str, str] = {}
    last_key = None
    for line in text.splitlines():
        if not line.strip():
            if cur:
                blocks.append(cur)
                cur, last_key = {}, None
            continue
        m = re.match(r"^(\S[^:]*?)\s*:\s?(.*)$", line)
        if m and not line.startswith(" "):
            last_key = m.group(1).strip()
            cur[last_key] = m.group(2).strip()
        elif last_key and line.startswith(" "):
            cur[last_key] += " " + line.strip()
    if cur:
        blocks.append(cur)
    return blocks


def first_cmd_word(cmd: str) -> str:
    c = cmd.strip()
    for w in ("sudo ", "proxychains4 -q ", "proxychains -q ", "proxychains4 ", "proxychains "):
        if c.startswith(w):
            c = c[len(w):]
    return (c.split(None, 1) or [""])[0].rsplit("/", 1)[-1].lower()


# =========================================================================== registry
@dataclass
class Extractor:
    name: str
    scope: str  # self | network
    fn: Callable[[str, str], list[Observation]]


EXTRACTORS: list[Extractor] = []


def extractor(name: str, scope: str):
    def deco(fn):
        EXTRACTORS.append(Extractor(name, scope, fn))
        return fn

    return deco


def run_extractors(command: str, output: str, scopes: set[str]) -> list[Observation]:
    results: list[Observation] = []
    if not output or not output.strip():
        return results
    for ex in EXTRACTORS:
        if ex.scope not in scopes:
            continue
        try:
            obs = ex.fn(command or "", output)
        except Exception:  # noqa: BLE001 - one bad parser must not kill ingestion
            continue
        for o in obs:
            o.command = command
        results.extend(obs)
    return results


# Facts that identify a host. A "self" observation carrying only processes or
# software (no identity) may enrich a host already resolved from context, but
# must never create one on its own.
_IDENTITY_FACTS = ("hostname", "fqdn", "domain", "os_name", "os_version",
                   "os_build", "arch", "kernel", "addresses", "ports")


def _self(kind: str, facts: dict, conf: int, summary: str) -> Observation:
    may_create = any(facts.get(k) for k in _IDENTITY_FACTS)
    return Observation(kind=kind, subject=Subject(self_host=True, may_create=may_create),
                       facts=facts, confidence=conf, summary=summary)


# =========================================================================== self: identity / network
_IPCONFIG_KV = re.compile(r"^\s{2,}(?P<k>[A-Za-z0-9 ()\-/]+?)[ .]*:\s?(?P<v>.*)$")


@extractor("ipconfig", "self")
def ipconfig(cmd: str, out: str) -> list[Observation]:
    if "Windows IP Configuration" not in out:
        return []
    facts: dict = {"addresses": []}
    adapter = None
    cur: dict = {}
    last_key = None
    adapters: list[tuple[str, dict]] = []
    globals_: dict = {}
    for line in out.splitlines():
        if line and not line.startswith(" ") and line.rstrip().endswith(":"):
            if adapter:
                adapters.append((adapter, cur))
            adapter, cur, last_key = line.rstrip()[:-1].strip(), {}, None
            continue
        m = _IPCONFIG_KV.match(line)
        target = cur if adapter else globals_
        if m:
            last_key = m.group("k").strip()
            target.setdefault(last_key, []).append(m.group("v").strip())
        elif last_key and line.strip():
            target[last_key].append(line.strip())
    if adapter:
        adapters.append((adapter, cur))

    host = (globals_.get("Host Name") or [None])[0]
    suffix = (globals_.get("Primary Dns Suffix") or [""])[0]
    if host:
        facts["hostname"] = host
        if suffix:
            facts["fqdn"] = f"{host}.{suffix}".lower()
            facts["domain"] = suffix.lower()
    dns_all: list[str] = []
    for name, a in adapters:
        if any("disconnected" in v.lower() for v in a.get("Media State", [])):
            continue
        ips = [useful_ip(v) for k in ("IPv4 Address", "IP Address", "IPv6 Address") for v in a.get(k, [])]
        ips = [i for i in ips if i]
        mac = norm_mac((a.get("Physical Address") or [None])[0])
        mask = (a.get("Subnet Mask") or [None])[0]
        gw = next((useful_ip(g) for g in a.get("Default Gateway", []) if useful_ip(g)), None)
        dns = [d for d in (useful_ip(x) for x in a.get("DNS Servers", [])) if d]
        dns_all += dns
        if not ips and not mac:
            continue
        for ip in ips or [None]:
            facts["addresses"].append(
                {"ip": ip, "mac": mac, "interface": name, "netmask": mask if ip and ":" not in ip else None,
                 "gateway": gw, "dns_servers": dns}
            )
    if dns_all:
        facts["extra"] = {"dns_servers": sorted(set(dns_all))}
    if not facts.get("hostname") and not facts["addresses"]:
        return []
    return [_self("ipconfig", facts, 85, f"ipconfig: {host or '?'} ({len(facts['addresses'])} addresses)")]


@extractor("systeminfo", "self")
def systeminfo(cmd: str, out: str) -> list[Observation]:
    if not ("Host Name:" in out and "OS Name:" in out):
        return []
    lines = out.splitlines()
    kv: dict[str, str] = {}
    for line in lines:
        m = re.match(r"^([A-Za-z][A-Za-z0-9 ().#/\-]+?):\s+(.*)$", line)
        if m and not line.startswith(" "):
            kv.setdefault(m.group(1).strip(), m.group(2).strip())
    facts: dict = {"extra": {}}
    host = kv.get("Host Name")
    if host:
        facts["hostname"] = host
    if kv.get("OS Name"):
        facts["os_name"] = kv["OS Name"]
    ver = kv.get("OS Version", "")
    m = re.match(r"([\d.]+)(?:.*Build (\d+))?", ver)
    if m:
        facts["os_version"] = m.group(1)
        if m.group(2):
            facts["os_build"] = m.group(2)
    st = kv.get("System Type", "").lower()
    if st:
        facts["arch"] = "x64" if "x64" in st or "64" in st else ("arm64" if "arm" in st else "x86")
    dom = kv.get("Domain")
    if dom and dom.upper() != "WORKGROUP":
        facts["domain"] = dom.lower()
        if host:
            facts["fqdn"] = f"{host}.{dom}".lower()
    for k in ("OS Manufacturer", "OS Configuration", "Original Install Date", "System Boot Time",
              "System Manufacturer", "System Model", "Logon Server", "Total Physical Memory"):
        if kv.get(k):
            facts["extra"][k.lower().replace(" ", "_")] = kv[k]
    kbs = re.findall(r"\bKB\d{6,8}\b", out)
    if kbs:
        facts["extra"]["hotfixes"] = sorted(set(kbs))
    # Network Card(s) section: "IP address(es)" then "[01]: 10.0.0.5"
    addrs = []
    in_ips = False
    for line in lines:
        if "IP address(es)" in line:
            in_ips = True
            continue
        if in_ips:
            m = re.match(r"^\s+\[\d+\]:\s*(\S+)\s*$", line)
            if m and useful_ip(m.group(1)):
                addrs.append({"ip": useful_ip(m.group(1))})
                continue
            if m:
                continue
            in_ips = False
    if addrs:
        facts["addresses"] = addrs
    return [_self("systeminfo", facts, 90, f"systeminfo: {host} - {facts.get('os_name', '')}")]


@extractor("hostname", "self")
def hostname(cmd: str, out: str) -> list[Observation]:
    c = cmd.strip().lower()
    if not (re.match(r"^(hostname(\.exe)?|\$env:computername|echo %computername%|cat /etc/hostname)\s*$", c)
            or re.match(r"^hostname\s+-[fs]\s*$", c)):
        return []
    lines = [l.strip() for l in out.splitlines() if l.strip()]
    if len(lines) != 1 or " " in lines[0] or len(lines[0]) > 255:
        return []
    short, fqdn, dom = split_host(lines[0])
    if not short:
        return []
    facts = {"hostname": short}
    if fqdn:
        facts.update(fqdn=fqdn, domain=dom)
    return [_self("hostname", facts, 85, f"hostname: {lines[0]}")]


@extractor("uname", "self")
def uname(cmd: str, out: str) -> list[Observation]:
    if first_cmd_word(cmd) != "uname":
        return []
    line = next((l for l in out.splitlines() if l.strip()), "")
    parts = line.split()
    if len(parts) < 3 or parts[0] not in ("Linux", "Darwin", "FreeBSD", "OpenBSD", "SunOS", "AIX"):
        return []
    facts: dict = {"os_name": parts[0], "hostname": split_host(parts[1])[0], "kernel": parts[2]}
    for a in ("x86_64", "aarch64", "i686", "armv7l", "amd64", "arm64"):
        if a in parts[3:]:
            facts["arch"] = a
            break
    return [_self("uname", facts, 60, f"uname: {parts[1]} {parts[2]}")]


@extractor("os-release", "self")
def os_release(cmd: str, out: str) -> list[Observation]:
    facts: dict = {}
    if "PRETTY_NAME=" in out:
        kv = {k: v.strip('"') for k, v in kv_lines(out, "=").items()}
        facts["os_name"] = kv.get("PRETTY_NAME")
        if kv.get("VERSION_ID"):
            facts["os_version"] = kv["VERSION_ID"]
    elif "Description:" in out and "Distributor ID:" in out:  # lsb_release -a
        kv = kv_lines(out)
        facts["os_name"] = kv.get("Description")
        facts["os_version"] = kv.get("Release")
    else:
        m = re.search(r"^((?:CentOS|Red Hat Enterprise Linux|Rocky Linux|AlmaLinux|Fedora)[^\n]*release [\d.]+[^\n]*)$",
                      out, re.M)
        if m and "release" in cmd:
            facts["os_name"] = m.group(1).strip()
    facts = {k: v for k, v in facts.items() if v}
    if not facts:
        return []
    return [_self("os-release", facts, 85, f"os: {facts.get('os_name')}")]


@extractor("ip-addr", "self")
def ip_addr(cmd: str, out: str) -> list[Observation]:
    w = first_cmd_word(cmd)
    if w not in ("ip", "ifconfig") and not re.search(r"^\d+: \S+: <", out, re.M):
        return []
    if w == "ip" and not re.search(r"\b(a|addr|address)\b", cmd):
        return []
    addrs: list[dict] = []
    iface, mac = None, None
    pending: list[dict] = []

    def flush():
        for a in pending:
            a["mac"] = a.get("mac") or mac
            addrs.append(a)
        pending.clear()

    for line in out.splitlines():
        m = re.match(r"^\d+:\s+([^:@\s]+)(?:@\S+)?:\s+<", line) or re.match(r"^([A-Za-z0-9_.\-]+):?\s+(?:flags=|Link encap)", line)
        if m:
            flush()
            iface, mac = m.group(1), None
            hw = re.search(r"HWaddr\s+([0-9a-fA-F:]{17})", line)
            if hw:
                mac = norm_mac(hw.group(1))
            continue
        m = re.search(r"(?:link/ether|ether)\s+([0-9a-fA-F:]{17})", line)
        if m:
            mac = norm_mac(m.group(1))
            continue
        m = re.search(r"\binet6?\s+(?:addr:\s*)?([0-9a-fA-F.:]+)(?:/(\d+))?", line)
        if m and iface and iface != "lo":
            ip = useful_ip(m.group(1))
            if ip:
                mask = None
                mm = re.search(r"(?:netmask|Mask:)\s*([\d.]+)", line)
                if mm:
                    mask = mm.group(1)
                elif m.group(2) and ":" not in ip:
                    mask = str(ipaddress.ip_network(f"0.0.0.0/{m.group(2)}").netmask)
                pending.append({"ip": ip, "interface": iface, "netmask": mask})
    flush()
    if not addrs:
        return []
    return [_self("ip-addr", {"addresses": addrs}, 80, f"interfaces: {', '.join(a['ip'] for a in addrs)}")]


# =========================================================================== self: processes
def _proc(pid=None, ppid=None, name=None, user=None, arch=None, session=None, cmdline=None) -> dict:
    def _int(v):
        try:
            return int(v)
        except (TypeError, ValueError):
            return None

    return {k: v for k, v in dict(pid=_int(pid), ppid=_int(ppid), name=name, user=user or None,
                                    arch=arch or None, session=session or None, cmdline=cmdline or None).items()
            if v is not None}


# Column headings seen in process tables, mapped to our field names.
_PS_COLUMNS = {
    "pid": "pid", "processid": "pid",
    "ppid": "ppid", "parentpid": "ppid", "parent": "ppid", "parentid": "ppid",
    "name": "name", "image": "image_name", "imagename": "name", "process": "name",
    "processname": "name", "executable": "name",
    "arch": "arch", "architecture": "arch", "bitness": "arch",
    "session": "session", "session#": "session", "sessionid": "session", "sess": "session",
    "user": "user", "username": "user", "owner": "user", "context": "user", "account": "user",
    "commandline": "cmdline", "cmdline": "cmdline", "command": "cmdline", "path": "cmdline",
    "services": "cmdline", "imagepath": "cmdline",
}
_SEPARATOR = re.compile(r"^[\s]*[-=_*#~]{3,}[\s\-=_*#~]*$")


def _ps_header(line: str) -> dict[int, str] | None:
    """If ``line`` is a process-table heading, map each column start to a field."""
    tokens = [(m.start(), m.group(0)) for m in re.finditer(r"\S+", line)]
    if not 2 <= len(tokens) <= 12:
        return None
    cols: dict[int, str] = {}
    for start, tok in tokens:
        field = _PS_COLUMNS.get(re.sub(r"[^a-z#]", "", tok.lower()))
        if field:
            cols[start] = field
    # "Image Name" (tasklist) is handled by its own extractor.
    if "image_name" in cols.values():
        return None
    if "pid" not in cols.values() or "name" not in cols.values():
        return None
    # Every heading must be recognised, or this is some other table that merely
    # happens to contain a PID column.
    return cols if len(cols) == len(tokens) else None


def _ps_section(lines: list[str], start: int, cols: dict[int, str]) -> list[dict]:
    """Parse the contiguous rows beneath a heading at ``lines[start]``."""
    spans: list[tuple[int, int | None]] = []
    fields: list[str] = []
    bounds = sorted(cols)
    # A dashed rule under the heading gives exact column widths; prefer it.
    if start + 1 < len(lines) and _SEPARATOR.match(lines[start + 1]):
        rule = lines[start + 1]
        runs = dashed_columns(rule, "-") or dashed_columns(rule, "=")
        if len(runs) == len(bounds):
            spans = runs
            fields = [cols[b] for b in bounds]
        start += 1
    if not spans:
        for i, b in enumerate(bounds):
            spans.append((b, bounds[i + 1] if i + 1 < len(bounds) else None))
            fields.append(cols[b])

    procs: list[dict] = []
    for line in lines[start + 1:]:
        if not line.strip() or _SEPARATOR.match(line) or _ps_header(line):
            break
        values = dict(zip(fields, slice_row(line, spans)))
        if not str(values.get("pid", "")).strip().isdigit():
            # Columns may have drifted; fall back to whitespace splitting.
            parts = line.split(None, len(fields) - 1)
            if len(parts) < 2 or not parts[0].strip().isdigit():
                break
            values = dict(zip(fields, parts))
            if not str(values.get("pid", "")).strip().isdigit():
                break
        procs.append(_proc(**{k: v for k, v in values.items() if k in
                              ("pid", "ppid", "name", "user", "arch", "session", "cmdline")}))
    return procs


@extractor("cs-ps", "self")
def cs_ps(cmd: str, out: str) -> list[Observation]:
    """Process listings printed as a table.

    Anchored on the table's own heading rather than the command name, so it works
    whatever produced the output, and stops at the end of that table so unrelated
    sections of a multi-command dump are not read as processes.
    """
    lines = out.splitlines()
    procs: list[dict] = []
    i = 0
    while i < len(lines):
        cols = _ps_header(lines[i])
        if cols:
            found = _ps_section(lines, i, cols)
            if len(found) >= 2:
                procs.extend(found)
                i += len(found)
        i += 1

    if not procs:
        # Tab-separated variant: name, ppid, pid, arch, user, session.
        for line in lines:
            f = line.split("\t")
            if len(f) >= 3 and f[1].strip().isdigit() and f[2].strip().isdigit():
                procs.append(_proc(pid=f[2], ppid=f[1], name=f[0], arch=f[3] if len(f) > 3 else None,
                                   user=f[4] if len(f) > 4 else None, session=f[5] if len(f) > 5 else None))

    # Deduplicate while keeping order (a dump may print the table more than once).
    seen: set = set()
    unique = []
    for pr in procs:
        key = (pr.get("pid"), pr.get("name"))
        if key not in seen:
            seen.add(key)
            unique.append(pr)
    if len(unique) < 3:
        return []
    return [_self("cs-ps", {"processes": unique, "process_method": "cs-ps"}, 80,
                  f"process list: {len(unique)} processes")]


@extractor("tasklist", "self")
def tasklist(cmd: str, out: str) -> list[Observation]:
    procs: list[dict] = []
    if '"Image Name","PID"' in out:
        rdr = csv.DictReader(io.StringIO(out[out.index('"Image Name"'):]))
        for r in rdr:
            procs.append(_proc(r.get("PID"), None, r.get("Image Name"), r.get("User Name"),
                               session=r.get("Session#"), cmdline=r.get("Services")))
    elif "Image Name" in out and "=====" in out:
        lines = out.splitlines()
        for r in parse_dashed_table(lines, "="):
            if not r.get("Image Name"):
                continue
            procs.append(_proc(r.get("PID"), None, r.get("Image Name"), r.get("User Name"),
                               session=r.get("Session#"), cmdline=r.get("Services")))
    if not procs:
        return []
    return [_self("tasklist", {"processes": procs, "process_method": "tasklist"}, 80, f"tasklist: {len(procs)} processes")]


@extractor("get-process", "self")
def get_process(cmd: str, out: str) -> list[Observation]:
    if not re.search(r"Handles\s+NPM\(K\)\s+PM\(K\)\s+WS\(K\)", out):
        return []
    procs = []
    for line in out.splitlines():
        t = line.split()
        if len(t) >= 7 and t[0].isdigit() and t[-3].isdigit() and t[-2].isdigit():
            procs.append(_proc(t[-3], None, t[-1], session=t[-2]))
    if not procs:
        return []
    return [_self("get-process", {"processes": procs, "process_method": "get-process"}, 75,
                  f"Get-Process: {len(procs)} processes")]


@extractor("ps-unix", "self")
def ps_unix(cmd: str, out: str) -> list[Observation]:
    lines = out.splitlines()
    if not lines:
        return []
    hdr_idx = next((i for i, l in enumerate(lines[:5]) if re.match(r"^\s*(USER|UID)\s+PID\s+", l)), None)
    if hdr_idx is None:
        return []
    hdr = lines[hdr_idx].split()
    procs = []
    if hdr[:3] == ["USER", "PID", "%CPU"]:
        for l in lines[hdr_idx + 1 :]:
            f = l.split(None, 10)
            if len(f) == 11 and f[1].isdigit():
                procs.append(_proc(f[1], None, f[10].split()[0].rsplit("/", 1)[-1], f[0], cmdline=f[10]))
    elif hdr[:3] == ["UID", "PID", "PPID"]:
        for l in lines[hdr_idx + 1 :]:
            f = l.split(None, 7)
            if len(f) == 8 and f[1].isdigit():
                procs.append(_proc(f[1], f[2], f[7].split()[0].rsplit("/", 1)[-1], f[0], cmdline=f[7]))
    if not procs:
        return []
    return [_self("ps-unix", {"processes": procs, "process_method": "ps"}, 80, f"ps: {len(procs)} processes")]


# =========================================================================== self: software
def _sw(name, version=None, vendor=None) -> dict | None:
    name = (name or "").strip()
    if not name:
        return None
    return {"name": name[:512], "version": (version or "").strip() or None, "vendor": (vendor or "").strip() or None}


@extractor("installed-software", "self")
def installed_software(cmd: str, out: str) -> list[Observation]:
    cl = cmd.lower()
    sw: list[dict] = []
    method = None

    # reg query ...\Uninstall /s
    if "REG_SZ" in out and ("DisplayName" in out):
        cur: dict = {}
        for line in out.splitlines() + ["HKEY_END"]:
            if line.startswith("HKEY_"):
                if cur.get("DisplayName"):
                    sw.append(_sw(cur["DisplayName"], cur.get("DisplayVersion"), cur.get("Publisher")))
                cur = {}
                continue
            m = re.match(r"^\s+(\S+)\s+REG_\w+\s+(.*)$", line)
            if m:
                cur[m.group(1)] = m.group(2)
        method = "reg-uninstall"

    # wmic product get name,version[,vendor]
    elif re.search(r"wmic\s+product", cl) or re.search(r"^Name\s{2,}(Vendor\s{2,})?Version\s*$", out, re.M):
        lines = [l for l in out.splitlines() if l.strip()]
        if lines:
            hdr = lines[0]
            cols = [(m.group(0), m.start()) for m in re.finditer(r"\S+", hdr)]
            for row in lines[1:]:
                vals = {}
                for i, (cname, start) in enumerate(cols):
                    end = cols[i + 1][1] if i + 1 < len(cols) else None
                    vals[cname.lower()] = row[start:end].strip() if end else row[start:].strip()
                sw.append(_sw(vals.get("name"), vals.get("version"), vals.get("vendor")))
        method = "wmic-product"

    # PowerShell table: DisplayName / Name + Version columns with ---- underline
    elif re.search(r"^\s*(DisplayName|Name)\b.*\n\s*-{3,}", out, re.M):
        rows = parse_dashed_table(out.splitlines(), "-")
        for r in rows:
            sw.append(_sw(r.get("DisplayName") or r.get("Name"), r.get("DisplayVersion") or r.get("Version"),
                          r.get("Publisher") or r.get("Vendor") or r.get("ProviderName")))
        method = "powershell"

    # PowerShell list output (Win32_Product, Get-Package | fl, Get-ItemProperty | fl)
    elif re.search(r"^(DisplayName|IdentifyingNumber|Name)\s+:", out, re.M) and re.search(
        r"(uninstall|win32_product|get-package|get-ciminstance|get-wmiobject)", cl
    ):
        for b in list_blocks(out):
            sw.append(_sw(b.get("DisplayName") or b.get("Name"), b.get("DisplayVersion") or b.get("Version"),
                          b.get("Publisher") or b.get("Vendor") or b.get("ProviderName")))
        method = "powershell"

    # dpkg -l
    elif "Desired=Unknown/Install" in out or re.search(r"^ii\s{2}\S+\s+\S+", out, re.M):
        for line in out.splitlines():
            if line.startswith("ii "):
                f = line.split(None, 4)
                if len(f) >= 3:
                    sw.append(_sw(f[1].split(":")[0], f[2], None))
        method = "dpkg"

    # apt list --installed
    elif re.search(r"^\S+/\S+ \S+ \S+ \[installed", out, re.M):
        for line in out.splitlines():
            m = re.match(r"^([^/\s]+)/\S+ (\S+) \S+ \[installed", line)
            if m:
                sw.append(_sw(m.group(1), m.group(2)))
        method = "apt"

    # rpm -qa
    elif re.search(r"\brpm\s+-q?a", cl):
        for line in out.splitlines():
            m = re.match(r"^(.+)-([^-]+)-([^-]+?)(?:\.(?:x86_64|noarch|i686|aarch64))?$", line.strip())
            if m:
                sw.append(_sw(m.group(1), f"{m.group(2)}-{m.group(3)}"))
        method = "rpm"

    sw = [s for s in sw if s]
    if not sw:
        return []
    return [_self("installed-software", {"software": sw, "software_method": method}, 80,
                  f"software ({method}): {len(sw)} packages")]


# =========================================================================== network: nmap
_NMAP_REPORT = re.compile(r"^Nmap scan report for (?:(?P<name>\S+) \((?P<ip>[^)]+)\)|(?P<ip2>\S+))")
_NMAP_PORT = re.compile(r"^(\d+)/(tcp|udp|sctp)\s+(open(?:\|filtered)?)\s+(\S+)(?:\s+(.*))?$")


@extractor("nmap", "network")
def nmap(cmd: str, out: str) -> list[Observation]:
    if "Nmap scan report for" not in out and "Host: " not in out:
        return []
    obs: list[Observation] = []
    cur: Observation | None = None

    def done():
        if cur and (cur.subject.ips or cur.subject.hostname):
            obs.append(cur)

    for line in out.splitlines():
        m = _NMAP_REPORT.match(line)
        if m:
            done()
            ip = useful_ip(m.group("ip") or m.group("ip2"))
            name = m.group("name")
            short, fqdn, dom = split_host(name)
            facts: dict = {"ports": [], "extra": {}}
            subj = Subject(ips=[ip] if ip else [])
            if short:
                facts["hostname"] = short
                subj.hostname = short
                if fqdn:
                    facts["fqdn"] = fqdn
            cur = Observation(kind="nmap", subject=subj, facts=facts, confidence=40)
            cur.facts["addresses"] = [{"ip": ip}] if ip else []
            continue
        if not cur:
            continue
        m = _NMAP_PORT.match(line)
        if m:
            cur.facts["ports"].append({"port": int(m.group(1)), "proto": m.group(2), "state": m.group(3),
                                       "service": m.group(4), "version": (m.group(5) or "").strip() or None})
            continue
        m = re.match(r"^MAC Address: ([0-9A-Fa-f:]{17})(?: \((.*)\))?", line)
        if m:
            mac = norm_mac(m.group(1))
            if mac:
                cur.subject.macs.append(mac)
                if cur.facts["addresses"]:
                    cur.facts["addresses"][0]["mac"] = mac
                if m.group(2):
                    cur.facts["extra"]["nic_vendor"] = m.group(2)
            continue
        m = re.match(r"^(?:OS details|Running(?: \(JUST GUESSING\))?): (.*)$", line)
        if m and "os_name" not in cur.facts:
            cur.facts["os_name"] = m.group(1).split(",")[0].strip()
            cur.facts["_os_conf"] = 30
            continue
        m = re.match(r"^Service Info: (.*)$", line)
        if m:
            for part in m.group(1).split(";"):
                k, _, v = part.strip().partition(": ")
                if k == "Host" and v and "hostname" not in cur.facts:
                    short, fqdn, dom = split_host(v)
                    if short:
                        cur.facts["hostname"] = short
                        cur.subject.hostname = cur.subject.hostname or short
                elif k == "OS" and v and "os_name" not in cur.facts:
                    cur.facts["os_name"] = v
                    cur.facts["_os_conf"] = 25
            continue
        # NSE scripts (smb-os-discovery, rdp-ntlm-info)
        m = re.match(r"^\|[_ ]?\s+(OS|Computer name|FQDN|Domain name|DNS_Computer_Name|DNS_Domain_Name|Product_Version):\s*(.*)$", line)
        if m:
            k, v = m.group(1), m.group(2).strip().strip("\x00").replace("\\x00", "")
            if k == "OS":
                cur.facts["os_name"] = re.sub(r"\s*\(.*\)$", "", v)
                cur.facts["_os_conf"] = 70
            elif k in ("Computer name",):
                cur.facts["hostname"] = v
                cur.subject.hostname = v
            elif k in ("FQDN", "DNS_Computer_Name"):
                short, fqdn, dom = split_host(v)
                if short:
                    cur.facts.update(hostname=short, fqdn=fqdn, domain=dom)
                    cur.subject.hostname = short
            elif k in ("Domain name", "DNS_Domain_Name"):
                cur.facts["domain"] = v.lower()
            elif k == "Product_Version":
                cur.facts["os_version"] = v
        # greppable output
        gm = re.match(r"^Host: (\S+) \(([^)]*)\)\s+(Ports|Status): (.*)$", line)
        if gm and gm.group(3) == "Ports":
            ip = useful_ip(gm.group(1))
            short, fqdn, _ = split_host(gm.group(2))
            ports = []
            for p in gm.group(4).split("\t")[0].split(", "):
                f = p.split("/")
                if len(f) >= 5 and f[1].startswith("open"):
                    ports.append({"port": int(f[0]), "proto": f[2], "state": f[1], "service": f[4] or None,
                                  "version": (f[6] if len(f) > 6 else "") or None})
            if ip:
                obs.append(Observation(kind="nmap", subject=Subject(ips=[ip], hostname=short),
                                       facts={"hostname": short, "addresses": [{"ip": ip}], "ports": ports},
                                       confidence=40))
    done()
    for o in obs:
        o.facts = {k: v for k, v in o.facts.items() if v not in (None, [], {})}
        o.summary = f"nmap: {o.subject.hostname or (o.subject.ips or ['?'])[0]} ({len(o.facts.get('ports', []))} open ports)"
    return obs


# =========================================================================== network: nxc / crackmapexec
_NXC = re.compile(
    r"^(?P<proto>SMB|WINRM|RDP|SSH|LDAP|LDAPS|MSSQL|WMI|FTP|NFS|VNC)\s+(?P<ip>[\d.]+)\s+(?P<port>\d+)\s+(?P<name>\S+)\s+(?P<msg>.*)$"
)


@extractor("netexec", "network")
def netexec(cmd: str, out: str) -> list[Observation]:
    hosts: dict[str, Observation] = {}
    for raw in out.splitlines():
        line = re.sub(r"\x1b\[[0-9;]*m", "", raw).strip()
        m = _NXC.match(line)
        if not m:
            continue
        ip = useful_ip(m.group("ip"))
        if not ip:
            continue
        name = m.group("name")
        o = hosts.get(ip)
        if not o:
            o = Observation(kind="netexec", subject=Subject(ips=[ip]), facts={"addresses": [{"ip": ip}], "ports": [], "extra": {}},
                            confidence=70)
            hosts[ip] = o
        if name and name.upper() not in ("NONE", "-") and not useful_ip(name):
            o.subject.hostname = name
            o.facts["hostname"] = name
        proto = m.group("proto").lower()
        port = int(m.group("port"))
        if not any(p["port"] == port for p in o.facts["ports"]):
            o.facts["ports"].append({"port": port, "proto": "tcp", "state": "open", "service": proto})
        msg = m.group("msg")
        info = re.match(r"^\[\*\]\s+(?P<os>.*?)\s*\((?:name|hostname):(?P<n>[^)]*)\)\s*\(domain:(?P<d>[^)]*)\)(?P<more>.*)$", msg)
        if info:
            os_text = info.group("os").strip()
            if os_text:
                bm = re.search(r"Build (\d+)", os_text)
                if bm:
                    o.facts["os_build"] = bm.group(1)
                if re.search(r"\bx64\b", os_text):
                    o.facts["arch"] = "x64"
                elif re.search(r"\bx86\b", os_text):
                    o.facts["arch"] = "x86"
                clean = re.sub(r"\s+Build \d+|\s+x(64|86)\b", "", os_text).strip()
                o.facts["os_name"] = clean or os_text
            dom = info.group("d").strip()
            if dom and dom.upper() != "WORKGROUP" and "." in dom:
                o.facts["domain"] = dom.lower()
                o.facts["fqdn"] = f"{info.group('n').strip()}.{dom}".lower()
            for k, v in re.findall(r"\((\w+):([^)]*)\)", info.group("more")):
                o.facts["extra"][f"{proto}_{k.lower()}"] = v
        if "(Pwn3d!)" in msg:
            o.facts["extra"][f"{proto}_admin_access"] = True
    out_obs = []
    for ip, o in hosts.items():
        o.facts = {k: v for k, v in o.facts.items() if v not in (None, [], {})}
        o.summary = f"netexec: {o.subject.hostname or ip}"
        out_obs.append(o)
    return out_obs


# =========================================================================== network: Cobalt Strike portscan
_CS_PORT = re.compile(r"^(?P<ip>\d+\.\d+\.\d+\.\d+):(?P<port>\d+)(?:\s+\((?P<info>.*)\))?\s*$")


@extractor("cs-portscan", "network")
def cs_portscan(cmd: str, out: str) -> list[Observation]:
    if first_cmd_word(cmd) != "portscan" and "Scanner module is complete" not in out:
        return []
    hosts: dict[str, Observation] = {}
    for line in out.splitlines():
        m = _CS_PORT.match(line.strip())
        if not m:
            continue
        ip = useful_ip(m.group("ip"))
        if not ip:
            continue
        o = hosts.setdefault(ip, Observation(kind="cs-portscan", subject=Subject(ips=[ip]),
                                             facts={"addresses": [{"ip": ip}], "ports": []}, confidence=55))
        port = int(m.group("port"))
        info = m.group("info") or ""
        p = {"port": port, "proto": "tcp", "state": "open"}
        im = re.search(r"platform: (\d+) version: ([\d.]+) name: (\S+) domain: (\S+)", info)
        if im:
            o.facts["os_version"] = im.group(2)
            o.facts["hostname"] = im.group(3)
            o.subject.hostname = im.group(3)
            o.facts["extra"] = {"netbios_domain": im.group(4)}
            if im.group(1) == "500":
                o.facts["os_name"] = "Windows"
        elif info:
            p["version"] = info
        if not any(x["port"] == port for x in o.facts["ports"]):
            o.facts["ports"].append(p)
    for ip, o in hosts.items():
        o.summary = f"portscan: {o.subject.hostname or ip} ({len(o.facts['ports'])} ports)"
    return list(hosts.values())


# =========================================================================== network: ARP / neighbour tables
@extractor("arp", "network")
def arp(cmd: str, out: str) -> list[Observation]:
    w = first_cmd_word(cmd)
    if not (w == "arp" or (w == "ip" and "neigh" in cmd) or "Internet Address      Physical Address" in out):
        return []
    obs = []
    for line in out.splitlines():
        m = re.match(r"^\s+(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})\s+(dynamic|static)", line) or re.match(
            r"^(\d+\.\d+\.\d+\.\d+) dev \S+ lladdr ([0-9a-fA-F:]{17})", line
        ) or re.match(r"^\S+ \((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-fA-F:]{17})", line)
        if not m:
            continue
        ip, mac = useful_ip(m.group(1)), norm_mac(m.group(2))
        if ip and mac:
            obs.append(Observation(kind="arp", subject=Subject(ips=[ip], macs=[mac], may_create=False),
                                   facts={"addresses": [{"ip": ip, "mac": mac}]}, confidence=60,
                                   summary=f"arp: {ip} is {mac}"))
    return obs
