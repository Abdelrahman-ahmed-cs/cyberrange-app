def test_player_cannot_change_own_role(client, login, csrf_post, db_query):
    login(client, "maya")
    csrf_post(client, "/profile", {"email": "maya@cyberrange.local", "role": "admin"})
    assert db_query("SELECT role FROM users WHERE username='maya'")[0][0] == "player"
    assert client.get("/manage").status_code == 403


def test_profile_page_has_no_role_control(client, login):
    login(client, "maya")
    assert "name=role" not in client.get("/profile").text


def test_email_can_still_be_updated(client, login, csrf_post, db_query):
    login(client, "maya")
    csrf_post(client, "/profile", {"email": "new@cyberrange.local"})
    assert db_query("SELECT email FROM users WHERE username='maya'")[0][0] == "new@cyberrange.local"
