from pathlib import Path

from app.parsers import cobaltstrike as cs
from app.parsers.extractors import run_extractors
from app.parsers.terminal import connect_target, parse_script_log, render_line

SAMPLES = Path(__file__).parent / "samples"


def test_render_line_editing():
    assert render_line("helx\b \blo") == "hello"
    assert render_line("progress 10%\rprogress 100%") == "progress 100%"
    assert render_line("\x1b[1;31mred\x1b[0m text\x1b[K") == "red text"
    assert render_line("abcdef\x1b[3D\x1b[K") == "abc"


def test_connect_target():
    assert connect_target("ssh -i key -p 2222 root@10.0.0.5") == "10.0.0.5"
    assert connect_target("proxychains -q evil-winrm -i 10.0.0.7 -u a -p b") == "10.0.0.7"
    assert connect_target("impacket-psexec corp.local/admin:pw@dc01.corp.local") == "dc01.corp.local"
    assert connect_target("wmiexec.py -hashes :abc corp/admin@10.0.0.9") == "10.0.0.9"
    assert connect_target("nmap -sV 10.0.0.0/24") is None


def test_terminal_sample():
    log = parse_script_log((SAMPLES / "terminal" / "kali_2026-12-08.log").read_bytes())
    assert log.home_host == "kali"
    cmds = {c.command: c for c in log.commands}
    assert "sudo nmap -sV -sC 10.10.20.0/24" in cmds  # typo + backspace cleaned up
    assert cmds["ipconfig /all"].location == "remote"
    assert cmds["ipconfig /all"].target == "10.10.20.15"
    assert cmds["uname -a"].shell_host == "web01"
    assert cmds["uname -a"].target == "10.10.20.30"
    assert cmds["echo done"].location == "local"
    assert cmds["sudo nmap -sV -sC 10.10.20.0/24"].ts_precision == "prompt"


def test_timing_file():
    raw = (b'Script started on 2026-12-09 21:00:00+00:00 [COLUMNS="80"]\n'
           b"user@box:~$ hostname\r\nbox\r\nuser@box:~$ id\r\nuid=0\r\n")
    # bytes: prompt+cmd line (22 incl \n), output (5), second prompt line (16), output (7)
    timing = "0.5 22\n0.1 5\n10.0 16\n0.2 7\n"
    log = parse_script_log(raw, timing)
    assert [c.command for c in log.commands] == ["hostname", "id"]
    assert (log.commands[1].ts - log.commands[0].ts).total_seconds() > 9
    assert log.commands[0].ts_precision == "exact"


def test_extractors_windows():
    out = (SAMPLES / "terminal" / "kali_2026-12-08.log").read_bytes()
    log = parse_script_log(out)
    by = {c.command: c for c in log.commands}
    ip = run_extractors("ipconfig /all", by["ipconfig /all"].output, {"self"})[0]
    assert ip.facts["hostname"] == "WS01"
    assert ip.facts["fqdn"] == "ws01.corp.local"
    assert ip.facts["addresses"][0]["mac"] == "00:50:56:a1:10:15"
    si = run_extractors("systeminfo", by["systeminfo"].output, {"self"})[0]
    assert si.facts["os_build"] == "19045" and si.facts["arch"] == "x64"
    assert "KB5032907" in si.facts["extra"]["hotfixes"]
    tl = run_extractors("tasklist", by["tasklist"].output, {"self"})[0]
    assert any(p["name"] == "lsass.exe" and p["pid"] == 632 for p in tl.facts["processes"])


def test_extractors_network():
    log = parse_script_log((SAMPLES / "terminal" / "kali_2026-12-08.log").read_bytes())
    nm = next(c for c in log.commands if c.command.startswith("sudo nmap"))
    obs = run_extractors(nm.command, nm.output, {"network"})
    dc = next(o for o in obs if o.subject.hostname == "DC01")
    assert dc.facts["fqdn"] == "dc01.corp.local"
    assert {p["port"] for p in dc.facts["ports"]} >= {53, 88, 389, 445}
    assert dc.subject.macs == ["00:50:56:a1:10:10"]


def test_cobaltstrike_parse():
    p = SAMPLES / "cobaltstrike" / "logs" / "261208" / "10.10.20.15" / "beacon_1840286733.log"
    info, entries = cs.parse_log(p.read_text(), "logs/261208/10.10.20.15/beacon_1840286733.log")
    assert info.beacon_id == "1840286733" and info.ip == "10.10.20.15" and info.year == 2026
    meta = entries[0].meta
    assert meta["computer"] == "WS01" and meta["elevated"] and meta["os_arch"] == "x64"
    inputs = [e for e in entries if e.type == "input"]
    assert inputs[0].operator == "neo"
    jump_task = next(e for e in entries if e.type == "task" and "beacon_bind_pipe" in e.rest)
    assert jump_task.mitre == ["T1021", "T1543.003", "T1569.002"]
    ps_out = next(e for e in entries if e.type == "output" and "Process List" in e.body)
    procs = run_extractors("ps", ps_out.body, {"self"})[0].facts["processes"]
    assert any(p["name"] == "rundll32.exe" and p["user"] == "CORP\\jdoe" for p in procs)


def test_complete_prefix_holds_back_last_entry():
    text = "12/08 10:00:00 UTC [input] <a> ls\n12/08 10:00:05 UTC [output]\nreceived output:\nfoo\n"
    cut = cs.complete_prefix_length(text)
    assert text[:cut].endswith("ls\n")


def test_process_table_is_scoped_to_its_section():
    """A table is found by its own heading, and other sections are left alone."""
    bar = "=" * 60
    dump = f"""{bar}
========================== Connections ======================
{bar}
  1024  2048  bytes queued
  4096  8192  bytes sent

{bar}
========================== Processes ========================
{bar}
 PID   PPID  Name                 Arch  Session  User
 ---   ----  ----                 ----  -------  -----
 0     0     [System Process]
 4     0     System               x64   0        NT AUTHORITY\\SYSTEM
 632   500   lsass.exe            x64   0        NT AUTHORITY\\SYSTEM
 4120  4088  explorer.exe         x64   1        CORP\\jdoe

{bar}
========================== Scheduled Tasks ==================
{bar}
 1   2   \\Microsoft\\Windows\\Defrag\\ScheduledDefrag
"""
    # The command name must not matter: tables arrive from many commands.
    for command in ("ps", "sa", ""):
        obs = [o for o in run_extractors(command, dump, {"self"}) if "processes" in o.facts]
        assert obs, f"no process table found for command {command!r}"
        procs = obs[0].facts["processes"]
        assert len(procs) == 4, [p.get("name") for p in procs]
        assert procs[0] == {"pid": 0, "ppid": 0, "name": "[System Process]"}  # blank columns
        assert procs[2]["name"] == "lsass.exe" and procs[2]["user"] == "NT AUTHORITY\\SYSTEM"


def test_process_table_without_a_dashed_rule():
    out = """PID    PPID   Name            User
4      0      System          NT AUTHORITY\\SYSTEM
632    500    lsass.exe       NT AUTHORITY\\SYSTEM
4120   4088   explorer.exe    CORP\\jdoe
"""
    obs = [o for o in run_extractors("sa", out, {"self"}) if "processes" in o.facts]
    assert obs and len(obs[0].facts["processes"]) == 3
    assert obs[0].facts["processes"][1]["name"] == "lsass.exe"


def test_activity_log_parse_and_detect():
    from app.parsers.activitylog import looks_like_activity_log, parse_activity_log
    csv_text = ("Start Time,End Time,Source IP,Destination IP,Command,Operator,Success,Deconflicted,Notes\r\n"
                "2026-12-08 09:15:00,2026-12-08 09:17:00,10.10.99.5,10.10.20.10,whoami /all,neo,Yes,No,recon\r\n"
                "2026-12-08 09:20:00,,10.10.99.5,10.10.20.15,net user /domain,trinity,N,Y,noisy\r\n"
                ",,,,,,,,\r\n"                                  # blank row ignored
                "not-a-date,,,,some note,bob,,,x\r\n")          # unparseable start -> skipped
    assert looks_like_activity_log(csv_text)
    log = parse_activity_log(csv_text)
    assert len(log.rows) == 2 and log.skipped == 1
    assert log.rows[0].success is True and log.rows[0].deconflicted is False
    assert log.rows[1].success is False and log.rows[1].deconflicted is True
    assert log.rows[1].dest_ip == "10.10.20.15"


def test_activity_log_tab_separated_with_loose_headers():
    from app.parsers.activitylog import looks_like_activity_log, parse_activity_log
    tsv = ("start\tsrc\tdst\taction\top\tresult\tdecon\tcomment\n"
           "2026-12-08T14:31:00Z\t10.10.99.5\t10.10.20.12\tjump psexec\tneo\tsuccess\tyes\tmoved to FS01\n")
    assert looks_like_activity_log(tsv)
    log = parse_activity_log(tsv)
    assert len(log.rows) == 1
    r = log.rows[0]
    assert r.command == "jump psexec" and r.operator == "neo" and r.dest_ip == "10.10.20.12"
    assert r.success is True and r.deconflicted is True


def test_activity_log_time_only_cells_use_engagement_date_as_utc():
    from datetime import date
    from app.parsers.activitylog import parse_activity_log
    tsv = ("start time\tcommand\toperator\n"
           "09:15:00\twhoami\tneo\n"            # bare time
           "09:20:00 UTC\tnet user\tneo\n"      # 'UTC' word
           "09:25:00Z\tnet group\tneo\n"        # Z suffix
           "2026-12-09 08:00:00\tday two\ttrinity\n"  # full date -> carries forward
           "08:30:00\tfollow up\ttrinity\n")    # time only, should be day two
    log = parse_activity_log(tsv, base_date=date(2026, 12, 8))
    got = [r.start.isoformat() for r in log.rows]
    assert got == [
        "2026-12-08T09:15:00+00:00",
        "2026-12-08T09:20:00+00:00",
        "2026-12-08T09:25:00+00:00",
        "2026-12-09T08:00:00+00:00",
        "2026-12-09T08:30:00+00:00",   # carried forward from the full-date row
    ], got
    assert not log.warnings


def test_terminal_csv_parse_and_detection():
    from app.parsers.terminal_csv import looks_like_terminal_csv, parse_terminal_csv
    from app.parsers.activitylog import looks_like_activity_log
    from datetime import date
    csv_text = ("start_time,end_time,source_ip/hostname,destination,username,command,status\r\n"
                "2026-12-08 09:15:00,09:15:30,10.10.99.5,10.10.20.10,corp\\jdoe,whoami /all,success\r\n"
                "09:20:00,,kali,DC01,corp\\admin,net user /domain,failed\r\n"
                ",,,,,,\r\n")                          # blank row ignored
    assert looks_like_terminal_csv(csv_text)
    assert not looks_like_activity_log(csv_text)       # must not be grabbed as an activity log
    log = parse_terminal_csv(csv_text, base_date=date(2026, 12, 8))
    assert len(log.rows) == 2 and log.skipped == 0
    assert log.rows[0].dest == "10.10.20.10" and log.rows[0].ok is True
    assert log.rows[1].dest == "DC01" and log.rows[1].ok is False
    assert log.rows[1].username == "corp\\admin"


def test_terminal_csv_not_confused_with_activity_log():
    from app.parsers.terminal_csv import looks_like_terminal_csv
    from app.parsers.activitylog import looks_like_activity_log
    # The deconfliction log has a 'deconflicted' column -> activity log, not terminal csv
    act = ("start time,end time,source ip,destination ip,command,operator,success,deconflicted,notes\n"
           "2026-12-08 09:15,,10.10.99.5,10.10.20.10,whoami,neo,yes,no,recon\n")
    assert looks_like_activity_log(act)
    assert not looks_like_terminal_csv(act)
