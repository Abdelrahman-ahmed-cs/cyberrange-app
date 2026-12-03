import sqlite3
import pytest
import app as appmod

ORIG_KEY = appmod.app.config["SECRET_KEY"]
OLD_DEFAULT_KEY = "cyberrange-dev-secret-change-me"
PASSWORDS = {"admin": "AdminPass!2026", "maya": "MayaPass!2026",
             "omar": "OmarPass!2026", "sara": "SaraPass!2026"}


@pytest.fixture
def app(tmp_path):
    """The Flask app pointed at a private database and upload folder for one test."""
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    (uploads / "evidence_readme.txt").write_text("practice evidence bundle")
    appmod.app.config.update(TESTING=True, SECRET_KEY=ORIG_KEY,
                             DATABASE=str(tmp_path / "test.sqlite"),
                             UPLOAD_FOLDER=str(uploads))
    return appmod.app


@pytest.fixture
def client(app):
    c = app.test_client()
    c.get("/login")  # first request creates the schema and demo data
    return c


@pytest.fixture
def csrf_post():
    """POST helper that also sends a CSRF token (ignored by builds that do not check it)."""
    def _post(client, url, data=None, **kw):
        with client.session_transaction() as s:
            s.setdefault("csrf_token", "test-token")
            token = s["csrf_token"]
        body = dict(data or {})
        body["csrf_token"] = token
        return client.post(url, data=body, **kw)
    return _post


@pytest.fixture
def login(csrf_post):
    def _login(client, user):
        r = csrf_post(client, "/login", {"identity": user, "password": PASSWORDS[user]})
        assert r.status_code == 302
        return client
    return _login


@pytest.fixture
def db_query(app, client):
    def _q(sql, args=()):
        conn = sqlite3.connect(app.config["DATABASE"])
        try:
            rows = conn.execute(sql, args).fetchall()
            conn.commit()
            return rows
        finally:
            conn.close()
    return _q
