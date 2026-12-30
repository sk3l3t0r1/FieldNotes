"""Background worker: drop-directory pickup, parsing queue, team server polling.

Run with ``python -m app.worker``. Safe to run more than one (files are
claimed atomically), but one is plenty for most engagements.
"""
from __future__ import annotations

import logging
import signal
import time

from .config import settings
from .db import SessionLocal, init_db
from .main import bootstrap_admin
from .services import collector
from .services.ingest import process_pending, scan_inbox

log = logging.getLogger("fieldnotes.worker")
_stop = False


def _handle(sig, frame):  # noqa: ARG001
    global _stop
    _stop = True


def tick() -> None:
    with SessionLocal() as db:
        n = scan_inbox(db)
        if n:
            log.info("picked up %d file(s) from inbox", n)
        while process_pending(db):
            pass
        for ts in collector.due_teamservers(db):
            log.info("polling team server %s (%s)", ts.name, ts.host)
            collector.run_poll(db, ts)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    settings.ensure_dirs()
    init_db()
    bootstrap_admin()
    signal.signal(signal.SIGTERM, _handle)
    signal.signal(signal.SIGINT, _handle)
    log.info("worker started (interval %ss)", settings.worker_interval)
    while not _stop:
        try:
            tick()
        except Exception:  # noqa: BLE001
            log.exception("worker tick failed")
        for _ in range(settings.worker_interval * 2):
            if _stop:
                break
            time.sleep(0.5)


if __name__ == "__main__":
    main()
