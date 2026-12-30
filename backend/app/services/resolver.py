"""Entity resolution: decide which Computer an observation is about, then merge facts.

Matching priority: hostname > MAC > IP. If a hostname match is found and an
IP/MAC match points at a *different* computer that has no hostname yet (e.g. an
nmap-only record), the two are merged automatically.

Scalar fields (os_name, hostname...) carry a confidence score so that a
``systeminfo`` result is not overwritten by an nmap OS guess; equal confidence
means newest wins.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from ..models import (
    Beacon,
    CommandRecord,
    Computer,
    ComputerAddress,
    Engagement,
    Observation as ObservationRow,
    Port,
    ProcessSnapshot,
    Software,
    TimelineEvent,
    utcnow,
)
from ..parsers.extractors import norm_mac, split_host, useful_ip
from ..parsers.types import Observation, Subject

SCALARS = ("hostname", "fqdn", "domain", "os_name", "os_version", "os_build", "arch", "kernel")


def _key(hostname: str | None) -> str | None:
    if not hostname:
        return None
    return hostname.split(".")[0].strip().lower() or None


class Resolver:
    def __init__(self, db: Session, engagement: Engagement):
        self.db = db
        self.eng = engagement
        self.op_hosts = {h.strip().lower() for h in (engagement.operator_hosts or []) if h}

    # ------------------------------------------------------------------ identify
    def identifiers(self, obs: Observation, context: Subject | None = None) -> Subject:
        s = Subject(
            hostname=obs.subject.hostname,
            fqdn=obs.subject.fqdn,
            ips=list(obs.subject.ips),
            macs=list(obs.subject.macs),
            may_create=obs.subject.may_create,
        )
        if obs.subject.self_host and context:
            s.hostname = s.hostname or context.hostname
            s.ips += context.ips
            s.macs += context.macs
        f = obs.facts
        if f.get("hostname") and (obs.subject.self_host or not s.hostname):
            # facts reported by the host itself are authoritative for its name
            s.hostname = f["hostname"]
        if obs.subject.self_host:
            for a in f.get("addresses", []):
                if a.get("ip"):
                    s.ips.append(a["ip"])
                if a.get("mac"):
                    s.macs.append(a["mac"])
        s.ips = [i for i in dict.fromkeys(useful_ip(x) for x in s.ips) if i]
        s.macs = [m for m in dict.fromkeys(norm_mac(x) for x in s.macs) if m]
        return s

    def is_operator(self, s: Subject) -> bool:
        if not self.op_hosts:
            return False
        if _key(s.hostname) in self.op_hosts:
            return True
        return any(ip in self.op_hosts for ip in s.ips)

    def resolve(self, s: Subject, create: bool = True) -> Computer | None:
        if s.is_empty() or self.is_operator(s):
            return None
        eid = self.eng.id
        by_host = by_mac = by_ip = None
        hk = _key(s.hostname or s.fqdn)
        if hk:
            by_host = self.db.scalar(
                select(Computer).where(Computer.engagement_id == eid, Computer.hostname_key == hk)
            )
        if s.macs:
            by_mac = self.db.scalar(
                select(Computer).join(ComputerAddress).where(
                    Computer.engagement_id == eid, ComputerAddress.mac.in_(s.macs)
                )
            )
        if s.ips:
            # Prefer a computer whose hostname matches/doesn't conflict
            cands = self.db.scalars(
                select(Computer).join(ComputerAddress).where(
                    Computer.engagement_id == eid, ComputerAddress.ip.in_(s.ips)
                ).order_by(Computer.updated_at.desc())
            ).unique().all()
            for c in cands:
                if not hk or not c.hostname_key or c.hostname_key == hk:
                    by_ip = c
                    break
        chosen = by_host or by_mac or by_ip
        if chosen:
            for other in (by_mac, by_ip):
                if other and other.id != chosen.id and not other.hostname_key:
                    self.merge(chosen, other)
            return chosen
        if not create or not s.may_create:
            return None
        # Only ever create a computer we can identify: a hostname or at least one
        # IP. A bare MAC (ARP noise) or an otherwise empty subject enriches an
        # existing host if one matched above, but never mints a new one - that was
        # the source of the hostname-less, address-less "ghost" computers.
        if not (s.hostname or s.fqdn or s.ips):
            return None
        c = Computer(engagement_id=eid, extra={}, tags=[])
        if s.hostname or s.fqdn:
            short, fqdn, dom = split_host(s.hostname or s.fqdn)
            c.hostname, c.hostname_key = short, _key(short)
            c.fqdn = fqdn or s.fqdn
        self.db.add(c)
        self.db.flush()
        # Attach the identifying addresses now, so a computer created straight from
        # resolve() (without a following apply()) still carries its IP/MAC and is
        # never left blank in the UI.
        for ip in s.ips:
            if not any(a.ip == ip for a in c.addresses):
                self.db.add(ComputerAddress(computer=c, engagement_id=eid, ip=ip, dns_servers=[]))
        if not s.ips:
            for mac in s.macs:
                if not any(a.mac == mac for a in c.addresses):
                    self.db.add(ComputerAddress(computer=c, engagement_id=eid, mac=mac, dns_servers=[]))
        self.db.flush()
        return c

    # ------------------------------------------------------------------ apply
    def apply(
        self,
        c: Computer,
        obs: Observation,
        ids: Subject,
        source_file_id: int | None,
        ts: datetime | None,
        compromised: bool = False,
    ) -> None:
        f = dict(obs.facts)
        ts = ts or obs.ts or utcnow()
        conf_map: dict = dict((c.extra or {}).get("_conf", {}))
        extra = dict(c.extra or {})

        # hostname may arrive as FQDN
        if f.get("hostname") and "." in f["hostname"]:
            short, fqdn, dom = split_host(f["hostname"])
            f["hostname"] = short
            f.setdefault("fqdn", fqdn)
            f.setdefault("domain", dom)
        os_conf = f.pop("_os_conf", None)
        for field in SCALARS:
            v = f.get(field)
            if not v:
                continue
            conf = os_conf if (os_conf is not None and field.startswith("os_")) else obs.confidence
            cur = getattr(c, field)
            if cur is None or conf >= conf_map.get(field, 0):
                setattr(c, field, str(v)[:255])
                conf_map[field] = conf
                if field == "hostname":
                    c.hostname_key = _key(str(v))
        if not c.hostname and ids.hostname:
            c.hostname, c.hostname_key = ids.hostname, _key(ids.hostname)
        for k, v in (f.get("extra") or {}).items():
            if k == "dns_servers" and isinstance(v, list):
                v = sorted(set(extra.get(k, [])) | set(v))
            extra[k] = v
        extra["_conf"] = conf_map
        c.extra = extra
        if compromised:
            c.compromised = True
        if c.first_seen is None or ts < c.first_seen:
            c.first_seen = ts
        if c.last_seen is None or ts > c.last_seen:
            c.last_seen = ts
        c.updated_at = utcnow()

        addrs = list(f.get("addresses") or [])
        if not addrs:
            # make sure at least the identifying IPs/MACs are recorded
            for ip in ids.ips:
                addrs.append({"ip": ip})
        for a in addrs:
            self._upsert_address(c, a, source_file_id, ts)
        for p in f.get("ports") or []:
            self._upsert_port(c, p, source_file_id, ts)
        if f.get("processes"):
            self._add_snapshot(c, f["processes"], f.get("process_method") or obs.kind, source_file_id, ts)
        for s in f.get("software") or []:
            self._upsert_software(c, s, f.get("software_method") or obs.kind, source_file_id, ts)

        data = {k: v for k, v in f.items() if k not in ("processes", "software")}
        if f.get("processes"):
            data["process_count"] = len(f["processes"])
        if f.get("software"):
            data["software_count"] = len(f["software"])
        self.db.add(
            ObservationRow(
                engagement_id=self.eng.id,
                computer_id=c.id,
                source_file_id=source_file_id,
                kind=obs.kind,
                summary=obs.summary,
                data=data,
                command=(obs.command or "")[:4000] or None,
                line_no=obs.line_no,
                observed_at=ts,
            )
        )

    def observe(
        self,
        obs: Observation,
        context: Subject | None,
        source_file_id: int | None,
        ts: datetime | None,
        compromised: bool = False,
    ) -> Computer | None:
        ids = self.identifiers(obs, context)
        c = self.resolve(ids, create=ids.may_create)
        if c:
            self.apply(c, obs, ids, source_file_id, ts, compromised=compromised)
        return c

    # ------------------------------------------------------------------ helpers
    def _upsert_address(self, c: Computer, a: dict, sfid, ts) -> None:
        ip, mac = useful_ip(a.get("ip")), norm_mac(a.get("mac"))
        if not ip and not mac:
            return
        existing = None
        for row in c.addresses:
            if ip and row.ip == ip:
                existing = row
                break
            if not ip and mac and row.mac == mac:
                existing = row
                break
        if existing is None and ip and mac:
            existing = next((r for r in c.addresses if r.mac == mac and r.ip is None), None)
        if existing is None:
            existing = ComputerAddress(computer=c, engagement_id=self.eng.id, ip=ip, mac=mac,
                                       source_file_id=sfid, first_seen=ts, dns_servers=[])
            self.db.add(existing)
        existing.ip = existing.ip or ip
        existing.mac = mac or existing.mac
        for k in ("interface", "netmask", "gateway"):
            if a.get(k):
                setattr(existing, k, a[k])
        if a.get("dns_servers"):
            existing.dns_servers = sorted(set(existing.dns_servers or []) | set(a["dns_servers"]))
        existing.last_seen = ts

    def _upsert_port(self, c: Computer, p: dict, sfid, ts) -> None:
        row = self.db.scalar(select(Port).where(Port.computer_id == c.id, Port.port == p["port"],
                                                Port.proto == p.get("proto", "tcp")))
        if row is None:
            row = Port(computer_id=c.id, port=p["port"], proto=p.get("proto", "tcp"))
            self.db.add(row)
        row.state = p.get("state") or row.state
        row.service = p.get("service") or row.service
        row.version = p.get("version") or row.version
        row.source_file_id = sfid
        row.last_seen = ts
        self.db.flush()

    def _add_snapshot(self, c: Computer, procs: list, method: str, sfid, ts) -> None:
        h = hashlib.sha256(
            json.dumps([c.id, ts.isoformat() if ts else None, method, procs], sort_keys=True, default=str).encode()
        ).hexdigest()
        if self.db.scalar(select(ProcessSnapshot.id).where(ProcessSnapshot.dedupe_hash == h)):
            return
        self.db.add(ProcessSnapshot(computer_id=c.id, captured_at=ts, method=method, source_file_id=sfid,
                                    processes=procs, dedupe_hash=h))

    def _upsert_software(self, c: Computer, s: dict, method: str, sfid, ts) -> None:
        row = self.db.scalar(select(Software).where(Software.computer_id == c.id, Software.name == s["name"],
                                                    Software.version == s.get("version")
                                                    if s.get("version") else Software.version.is_(None)))
        if row is None:
            row = Software(computer_id=c.id, name=s["name"], version=s.get("version"), first_seen=ts)
            self.db.add(row)
        row.vendor = s.get("vendor") or row.vendor
        row.method = method
        row.source_file_id = sfid
        row.last_seen = ts
        self.db.flush()

    # ------------------------------------------------------------------ merge
    def merge(self, keep: Computer, drop: Computer) -> Computer:
        if keep.id == drop.id:
            return keep
        db = self.db
        db.flush()
        for model in (ObservationRow, ProcessSnapshot, CommandRecord, TimelineEvent, Beacon):
            db.execute(update(model).where(model.computer_id == drop.id).values(computer_id=keep.id))
        for addr in list(drop.addresses):
            if any(a.ip and a.ip == addr.ip for a in keep.addresses):
                db.delete(addr)
                continue
            addr.computer = keep
        for row in db.scalars(select(Port).where(Port.computer_id == drop.id)).all():
            if db.scalar(select(Port.id).where(Port.computer_id == keep.id, Port.port == row.port,
                                               Port.proto == row.proto)):
                db.delete(row)
            else:
                row.computer_id = keep.id
        for row in db.scalars(select(Software).where(Software.computer_id == drop.id)).all():
            vcond = Software.version.is_(None) if row.version is None else Software.version == row.version
            if db.scalar(select(Software.id).where(Software.computer_id == keep.id, Software.name == row.name,
                                                   vcond)):
                db.delete(row)
            else:
                row.computer_id = keep.id
        for field in SCALARS:
            if not getattr(keep, field) and getattr(drop, field):
                setattr(keep, field, getattr(drop, field))
        keep.hostname_key = _key(keep.hostname)
        keep.compromised = keep.compromised or drop.compromised
        keep.tags = sorted(set(keep.tags or []) | set(drop.tags or []))
        if drop.notes:
            keep.notes = ((keep.notes or "") + "\n\n" + drop.notes).strip()
        ex = dict(drop.extra or {})
        ex.update(keep.extra or {})
        keep.extra = ex
        for attr, fn in (("first_seen", min), ("last_seen", max)):
            vals = [v for v in (getattr(keep, attr), getattr(drop, attr)) if v]
            if vals:
                setattr(keep, attr, fn(vals))
        db.flush()
        db.expire(drop, ["addresses"])
        db.delete(drop)
        db.flush()
        db.refresh(keep)
        return keep
