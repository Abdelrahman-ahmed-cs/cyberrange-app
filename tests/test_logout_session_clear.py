def test_logout_empties_the_session(client, login):
    """Signing out must drop the whole session, not just the user id."""
    login(client, "maya")
    with client.session_transaction() as s:
        assert s["user_id"]

    r = client.get("/logout")
    assert r.status_code == 302

    with client.session_transaction() as s:
        assert dict(s) == {}


def test_after_logout_protected_pages_redirect(client, login):
    login(client, "maya")
    client.get("/logout")
    r = client.get("/dashboard")
    assert r.status_code == 302
    assert "/login" in r.headers["Location"]
