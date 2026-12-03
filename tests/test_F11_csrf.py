def test_post_without_token_is_rejected(client, login, db_query):
    login(client, "maya")
    r = client.post("/profile", data={"email": "attacker@evil.test"})
    assert r.status_code in (400, 403)
    assert db_query("SELECT email FROM users WHERE username='maya'")[0][0] == "maya@cyberrange.local"


def test_post_with_wrong_token_is_rejected(client, login, db_query):
    login(client, "maya")
    client.get("/profile")
    r = client.post("/profile", data={"email": "attacker@evil.test", "csrf_token": "wrong"})
    assert r.status_code in (400, 403)


def test_forms_carry_a_token_and_it_works(client, login):
    login(client, "maya")
    html = client.get("/profile").text
    assert 'name=csrf_token' in html
    token = html.split('name=csrf_token value="')[1].split('"')[0]
    r = client.post("/profile", data={"email": "ok@cyberrange.local", "csrf_token": token})
    assert r.status_code == 302
