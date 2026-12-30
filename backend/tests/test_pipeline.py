import io
import os
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from app.db import SessionLocal
from app.main import app
from app.services.ingest import process_pending

SAMPLES = Path(__file__).parent / "samples"


def _zip_cs() -> bytes:
    buf = io.BytesIO()
    root = SAMPLES / "cobaltstrike"
    with zipfile.ZipFile(buf, "w") as z:
        for dirpath, _, files in os.walk(root / "logs"):
            for f in files:
                full = Path(dirpath) / f
                z.write(full, full.relative_to(root))
    return buf.getvalue()


def test_end_to_end():
    with TestClient(app) as c:
        tok = c.post("/api/auth/login", json={"username": "admin", "password": "adminadmin"}).json()["token"]
        h = {"Authorization": f"Bearer {tok}"}
        eid = c.post("/api/engagements", json={"name": "E2E"}, headers=h).json()["id"]
        files = [("files", ("kali.log", (SAMPLES / "terminal" / "kali_2026-12-08.log").read_bytes())),
                 ("files", ("cs.zip", _zip_cs()))]
        r = c.post(f"/api/engagements/{eid}/upload", files=files, headers=h)
        assert r.status_code == 200, r.text
        assert {x["kind"] for x in r.json()} == {"terminal", "cs_beacon", "cs_events"}
        with SessionLocal() as db:
            process_pending(db)
        srcs = c.get(f"/api/engagements/{eid}/sources", headers=h).json()
        assert all(s["status"] == "done" for s in srcs), srcs

        comps = {x["hostname"]: x for x in c.get(f"/api/engagements/{eid}/computers", headers=h).json()}
        assert set(comps) >= {"WS01", "DC01", "web01", "FS01"}
        ws = comps["WS01"]
        assert ws["compromised"] and "10.10.20.15" in ws["ips"] and ws["macs"] == ["00:50:56:a1:10:15"]
        assert ws["os_name"] == "Microsoft Windows 10 Enterprise"
        assert not comps["DC01"]["compromised"]
        assert comps["web01"]["os_name"] == "Ubuntu 22.04.3 LTS"

        d = c.get(f"/api/computers/{ws['id']}", headers=h).json()
        assert d["beacons"][0]["user"] == "jdoe"
        assert len(d["process_snapshots"]) == 2
        assert any(s["name"] == "CrowdStrike Windows Sensor" for s in d["software"])

        tl = c.get(f"/api/engagements/{eid}/timeline", params={"source": "cobaltstrike", "type": "command"},
                   headers=h).json()["items"]
        by = {e["command"]: e for e in tl}
        assert "Process List" in by["ps"]["output"]
        assert "Scanner module" in by["portscan 10.10.20.0/24 445,3389 arp 1024"]["output"]
        assert not by["upload /home/trinity/tools/agent.exe"]["output"]
        assert by["jump psexec64 FS01 smb"]["mitre"] == ["T1021", "T1543.003", "T1569.002"]

        # re-uploading the same file is a no-op
        r = c.post(f"/api/engagements/{eid}/upload", files=files[:1], headers=h)
        assert r.json()[0]["duplicate"]

        csv = c.get(f"/api/engagements/{eid}/timeline/export", params={"format": "csv"}, headers=h)
        assert csv.status_code == 200 and "jump psexec64" in csv.text

        # merge two computers
        other = c.post(f"/api/engagements/{eid}/computers", json={"hostname": "WS01-OLD", "ip": "10.10.20.99"},
                       headers=h).json()
        m = c.post(f"/api/computers/{ws['id']}/merge", json={"other_id": other["id"]}, headers=h).json()
        assert "10.10.20.99" in m["ips"]


def test_activity_log_upload_links_to_hosts():
    """An uploaded deconfliction log lands on the timeline, linked to the target host."""
    with TestClient(app) as c:
        tok = c.post("/api/auth/login", json={"username": "admin", "password": "adminadmin"}).json()["token"]
        h = {"Authorization": f"Bearer {tok}"}
        eid = c.post("/api/engagements", json={"name": "ActivityLog"}, headers=h).json()["id"]
        # a known host for the destination IP to resolve against
        c.post(f"/api/engagements/{eid}/computers", json={"hostname": "DC01", "ip": "10.10.20.10"}, headers=h)

        csv_text = ("start time,end time,source ip,destination ip,command,operator,success,deconflicted,notes\n"
                    "2026-12-08 09:15:00,2026-12-08 09:17:00,10.10.99.5,10.10.20.10,whoami /all,neo,yes,no,recon\n"
                    "2026-12-08 09:40:00,,10.10.99.5,10.10.20.99,portscan,trinity,no,yes,no host yet\n")
        r = c.post(f"/api/engagements/{eid}/upload", headers=h,
                   files=[("files", ("deconfliction.csv", csv_text.encode()))])
        assert r.status_code == 200, r.text
        assert r.json()[0]["kind"] == "activity_log"
        with SessionLocal() as db:
            process_pending(db)

        src = c.get(f"/api/engagements/{eid}/sources", headers=h).json()[0]
        assert src["status"] == "done", src
        assert src["stats"]["timeline_events"] == 2 and src["stats"]["linked_to_hosts"] == 1

        tl = c.get(f"/api/engagements/{eid}/timeline", params={"source": "activitylog"}, headers=h).json()["items"]
        assert len(tl) == 2
        by_cmd = {e["command"]: e for e in tl}
        assert by_cmd["whoami /all"]["computer_id"] is not None          # linked to DC01
        assert "success" in by_cmd["whoami /all"]["message"]
        assert by_cmd["portscan"]["flagged"] is True                     # deconflicted => flagged
        assert by_cmd["portscan"]["analyst_note"] == "no host yet"


def test_terminal_csv_upload_populates_timeline():
    with TestClient(app) as c:
        tok = c.post("/api/auth/login", json={"username": "admin", "password": "adminadmin"}).json()["token"]
        h = {"Authorization": f"Bearer {tok}"}
        eid = c.post("/api/engagements", json={"name": "TermCSV", "start_date": "2026-12-08T00:00:00Z",
                                               "operator_hosts": ["kali"]}, headers=h).json()["id"]
        csv_text = ("start_time,end_time,source_ip/hostname,destination,username,command,status\n"
                    "2026-12-08 09:15:00,09:15:30,10.10.99.5,10.10.20.10,corp\\jdoe,whoami /all,success\n"
                    "2026-12-08 09:20:00,,kali,10.10.20.10,corp\\jdoe,net user /domain,failed\n"
                    "2026-12-08 09:25:00,,kali,kali,root,nmap -sV 10.10.20.0/24,success\n")  # dest=operator host
        r = c.post(f"/api/engagements/{eid}/upload", headers=h,
                   files=[("files", ("commands.csv", csv_text.encode()))])
        assert r.status_code == 200, r.text
        assert r.json()[0]["kind"] == "terminal_csv"
        with SessionLocal() as db:
            process_pending(db)

        src = c.get(f"/api/engagements/{eid}/sources", headers=h).json()[0]
        assert src["status"] == "done", src
        assert src["stats"]["timeline_events"] == 3          # commands live on the timeline now
        assert src["stats"]["linked_to_hosts"] == 2          # kali destination excluded (operator host)

        # commands appear as timeline events, not a separate section
        tl_all = c.get(f"/api/engagements/{eid}/timeline", params={"source": "terminal"}, headers=h).json()["items"]
        assert len(tl_all) == 3
        whoami = next(e for e in tl_all if e["command"] == "whoami /all")
        assert whoami["computer_id"] is not None and whoami["user"] == "corp\\jdoe"
        assert "10.10.20.10" in (whoami["message"] or "")

        # destination host was created and marked compromised by the successful command
        comps = {x["hostname"] or x["ips"][0]: x for x in c.get(f"/api/engagements/{eid}/computers", headers=h).json()}
        assert "10.10.20.10" in comps and comps["10.10.20.10"]["compromised"]
        assert "kali" not in comps                            # operator host never became a computer

        # failed command is flagged on the timeline
        tl = c.get(f"/api/engagements/{eid}/timeline", params={"source": "terminal", "flagged": True}, headers=h).json()["items"]
        assert any(e["command"] == "net user /domain" for e in tl)
