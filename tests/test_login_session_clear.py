def test_login_starts_from_an_empty_session(app, client, csrf_post, db_query):
    """A successful sign-in must drop whatever the old session carried."""
    with client.session_transaction() as s:
        s["stale_marker"] = "left over from before"
        s["user_id"] = 1
        s["role"] = "admin"

    r = csrf_post(client, "/login", {"identity": "maya", "password": "MayaPass!2026"})
    assert r.status_code == 302

    maya_id = db_query("SELECT id FROM users WHERE username='maya'")[0][0]
    with client.session_transaction() as s:
        assert "stale_marker" not in s
        assert s["user_id"] == maya_id
        assert s["role"] == "player"


def test_failed_login_does_not_start_a_session(client, csrf_post):
    r = csrf_post(client, "/login", {"identity": "maya", "password": "wrong-password"})
    assert r.status_code == 200
    with client.session_transaction() as s:
        assert "user_id" not in s
