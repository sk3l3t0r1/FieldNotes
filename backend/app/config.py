"""Runtime configuration, read from environment variables.

Everything has a sane default so the stack can boot with only
FIELDNOTES_SECRET_KEY and a database URL set.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _bool(name: str, default: bool) -> bool:
    v = os.environ.get(name)
    if v is None:
        return default
    return v.strip().lower() in {"1", "true", "yes", "on"}


@dataclass
class Settings:
    database_url: str = field(
        default_factory=lambda: os.environ.get(
            "FIELDNOTES_DATABASE_URL", "sqlite:///./fieldnotes.db"
        )
    )
    secret_key: str = field(
        default_factory=lambda: os.environ.get("FIELDNOTES_SECRET_KEY", "change-me-in-production")
    )
    data_dir: Path = field(
        default_factory=lambda: Path(os.environ.get("FIELDNOTES_DATA_DIR", "./data")).resolve()
    )
    token_ttl_minutes: int = field(
        default_factory=lambda: int(os.environ.get("FIELDNOTES_TOKEN_TTL_MINUTES", "720"))
    )
    admin_username: str = field(
        default_factory=lambda: os.environ.get("FIELDNOTES_ADMIN_USERNAME", "admin")
    )
    admin_password: str | None = field(
        default_factory=lambda: os.environ.get("FIELDNOTES_ADMIN_PASSWORD")
    )
    # Seconds between drop-directory scans / pending-file sweeps in the worker.
    worker_interval: int = field(
        default_factory=lambda: int(os.environ.get("FIELDNOTES_WORKER_INTERVAL", "10"))
    )
    # Extra prompt regexes (one per line, python syntax, must contain a (?P<cmd>...) group).
    extra_prompt_regex: str = field(
        default_factory=lambda: os.environ.get("FIELDNOTES_EXTRA_PROMPT_REGEX", "")
    )
    # Build computer objects for the tester's own box (local commands like `ip a`).
    track_local_host: bool = field(
        default_factory=lambda: _bool("FIELDNOTES_TRACK_LOCAL_HOST", False)
    )
    max_upload_mb: int = field(
        default_factory=lambda: int(os.environ.get("FIELDNOTES_MAX_UPLOAD_MB", "512"))
    )

    # Path to show users for the drop folder (the host-side path when running in Docker).
    inbox_display: str = field(default_factory=lambda: os.environ.get("FIELDNOTES_INBOX_DISPLAY_PATH", ""))

    @property
    def uploads_dir(self) -> Path:
        return self.data_dir / "uploads"

    @property
    def inbox_dir(self) -> Path:
        return self.data_dir / "inbox"

    @property
    def mirror_dir(self) -> Path:
        return self.data_dir / "teamservers"

    def ensure_dirs(self) -> None:
        for d in (self.data_dir, self.uploads_dir, self.inbox_dir, self.mirror_dir):
            d.mkdir(parents=True, exist_ok=True)


settings = Settings()
