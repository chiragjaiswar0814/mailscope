import importlib
import os
from pathlib import Path
import sys
import tempfile

from fastapi.testclient import TestClient


_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))


def test_dashboard_ok():
    app = _make_test_app()
    client = TestClient(app)
    r = client.get("/dashboard")
    assert r.status_code == 200
    assert "MailScope" in r.text


def test_new_case_page_ok():
    app = _make_test_app()
    client = TestClient(app)
    r = client.get("/cases/new")
    assert r.status_code == 200


def test_create_header_case():
    app = _make_test_app()
    client = TestClient(app)
    payload = {
        "label": "Test: headers",
        "source_type": "headers",
        "raw_headers": "From: Alice <alice@example.com>\nSubject: Hello\nDate: Tue, 01 Jan 2025 00:00:00 +0000\nMessage-ID: <abc@example.com>\n",
        "raw_body": "Please verify your account: https://example.com/login",
        "analyst_notes": "note",
    }
    r = client.post("/cases", data=payload, follow_redirects=False)
    assert r.status_code in {303, 302}
    assert r.headers.get("location", "").startswith("/cases/")


def _make_test_app():
    base = Path(tempfile.gettempdir()) / "mailscope_pytest"
    base.mkdir(parents=True, exist_ok=True)
    db_path = base / "test.sqlite3"

    os.environ["MAILSCOPE_DB_PATH"] = str(db_path)
    os.environ["MAILSCOPE_SECRET_KEY"] = "test-secret"
    os.environ["MAILSCOPE_DEMO_SEED"] = "0"

    import app.config as config
    import app.main as main
    import app.db as db

    importlib.reload(config)
    importlib.reload(db)
    importlib.reload(main)

    db.init_db()
    return main.app
