import shutil
import socket
import tempfile
from pathlib import Path

import paramiko
from sqlalchemy import select

from app.db import SessionLocal, init_db
from app.config import settings
from app.models import Engagement, TeamServer, TimelineEvent
from app.security import encrypt_secret
from app.services import collector
from sftp_stub import serve

SAMPLES = Path(__file__).parent / "samples" / "cobaltstrike" / "logs"


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def test_incremental_poll_and_host_key_pinning():
    settings.ensure_dirs()
    init_db()
    tmp = Path(tempfile.mkdtemp())
    root = tmp / "logs"
    shutil.copytree(SAMPLES, root)
    beacon = root / "261208" / "10.10.20.15" / "beacon_1840286733.log"
    full = beacon.read_text()
    beacon.write_text("".join(full.splitlines(keepends=True)[:26]))  # cut mid-output

    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    import io

    pem = Ed25519PrivateKey.generate().private_bytes(ser.Encoding.PEM, ser.PrivateFormat.OpenSSH,
                                                     ser.NoEncryption()).decode()
    ckey = paramiko.Ed25519Key.from_private_key(io.StringIO(pem))
    port = _free_port()
    serve(port, "cs", ckey, paramiko.RSAKey.generate(2048))

    with SessionLocal() as db:
        e = Engagement(name="collector", slug=f"collector-{port}", operator_hosts=[])
        db.add(e)
        db.commit()
        ts = TeamServer(engagement_id=e.id, name="ts", host="127.0.0.1", port=port, username="cs",
                        auth_type="key", secret_enc=encrypt_secret(pem), log_path=str(root))
        db.add(ts)
        db.commit()

        def ps_lines():
            ev = db.scalar(select(TimelineEvent).where(TimelineEvent.engagement_id == e.id,
                                                       TimelineEvent.command == "ps"))
            return len((ev.output or "").splitlines()) if ev else 0

        collector.run_poll(db, ts)
        assert ts.last_status.startswith("OK"), ts.last_status
        assert ts.host_key_fingerprint.startswith("SHA256:")
        collector.run_poll(db, ts)  # file stable -> held-back entry flushed
        beacon.write_text(full)
        collector.run_poll(db, ts)
        collector.run_poll(db, ts)
        assert ps_lines() == 11
        n = db.scalar(select(TimelineEvent.id).where(TimelineEvent.engagement_id == e.id).order_by(TimelineEvent.id.desc()))
        collector.run_poll(db, ts)  # nothing new -> no new events
        assert db.scalar(select(TimelineEvent.id).where(TimelineEvent.engagement_id == e.id)
                         .order_by(TimelineEvent.id.desc())) == n

        ts.host_key_fingerprint = "SHA256:not-the-right-key"
        db.commit()
        collector.run_poll(db, ts)
        assert "HostKeyMismatch" in ts.last_status
