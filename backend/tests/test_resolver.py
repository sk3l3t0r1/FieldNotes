"""Computer creation guards: no identity => no computer."""
import uuid

import pytest

from app.db import SessionLocal, init_db
from app.models import Computer, Engagement
from app.parsers.types import Observation, Subject
from app.services.resolver import Resolver


@pytest.fixture
def r():
    init_db()
    db = SessionLocal()
    eng = Engagement(name="resolver-test", slug=f"rt-{uuid.uuid4().hex[:8]}", operator_hosts=[])
    db.add(eng)
    db.commit()
    resolver = Resolver(db, eng)
    try:
        yield resolver
    finally:
        db.rollback()
        db.close()


def _count(r) -> int:
    return r.db.query(Computer).filter_by(engagement_id=r.eng.id).count()


def test_mac_only_subject_does_not_create(r):
    assert r.resolve(Subject(macs=["00:11:22:33:44:55"])) is None
    assert r.resolve(Subject()) is None
    assert _count(r) == 0


def test_ip_subject_creates_and_records_the_address(r):
    c = r.resolve(Subject(ips=["10.0.0.9"]))
    assert c is not None
    assert [a.ip for a in c.addresses] == ["10.0.0.9"]


def test_process_only_observation_never_mints_a_host(r):
    obs = Observation(kind="cs-ps", subject=Subject(self_host=True, may_create=False),
                      facts={"processes": [{"pid": 4, "name": "System"}], "process_method": "cs-ps"})
    assert r.observe(obs, context=Subject(self_host=True), source_file_id=None, ts=None) is None
    assert _count(r) == 0


def test_process_list_attaches_to_a_host_resolved_from_context(r):
    host = r.resolve(Subject(hostname="WS01", ips=["10.0.0.5"]))
    obs = Observation(kind="cs-ps", subject=Subject(self_host=True, may_create=False),
                      facts={"processes": [{"pid": 4, "name": "System"}], "process_method": "cs-ps"})
    got = r.observe(obs, context=Subject(self_host=True, hostname="WS01", ips=["10.0.0.5"]),
                    source_file_id=None, ts=None)
    assert got is not None and got.id == host.id
    assert _count(r) == 1
