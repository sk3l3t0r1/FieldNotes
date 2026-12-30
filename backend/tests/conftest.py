import os
import sys
import tempfile
from pathlib import Path

_tmp = tempfile.mkdtemp(prefix="fieldnotes-test-")
os.environ.setdefault("FIELDNOTES_DATABASE_URL", f"sqlite:///{_tmp}/test.db")
os.environ.setdefault("FIELDNOTES_DATA_DIR", f"{_tmp}/data")
os.environ.setdefault("FIELDNOTES_ADMIN_PASSWORD", "adminadmin")
os.environ.setdefault("FIELDNOTES_SECRET_KEY", "test-secret-key-test-secret-key-0123")

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

if not (HERE / "samples" / "terminal").exists():
    import make_samples

    make_samples.main()
