import hashlib
from pathlib import Path
from flask.json.tag import TaggedJSONSerializer
from itsdangerous import URLSafeTimedSerializer
from conftest import OLD_DEFAULT_KEY


def _forged_cookie(user_id):
    s = URLSafeTimedSerializer(OLD_DEFAULT_KEY, salt="cookie-session",
                               serializer=TaggedJSONSerializer(),
                               signer_kwargs={"key_derivation": "hmac", "digest_method": hashlib.sha1})
    return s.dumps({"user_id": user_id})


def test_session_signed_with_old_default_key_is_rejected(client):
    client.set_cookie("session", _forged_cookie(1))  # user 1 is the admin
    assert client.get("/manage").status_code != 200
    assert client.get("/dashboard").status_code == 302


def test_secret_key_is_not_the_published_default(app):
    assert app.config["SECRET_KEY"] != OLD_DEFAULT_KEY


def test_cookie_flags_and_debug_off(app):
    assert app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert app.config["SESSION_COOKIE_SAMESITE"] == "Lax"
    source = (Path(__file__).resolve().parent.parent / "app.py").read_text()
    assert "debug=True" not in source
