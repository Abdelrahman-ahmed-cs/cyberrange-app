def test_challenge_api_omits_flag_hash(client, login):
    login(client, "maya")
    r = client.get("/api/challenge/1")
    assert r.status_code == 200
    assert "flag_hash" not in r.get_json()
    assert "scrypt" not in r.text and "pbkdf2" not in r.text


def test_challenge_api_still_returns_public_fields(client, login):
    login(client, "maya")
    data = client.get("/api/challenge/1").get_json()
    assert data["title"] == "Cookie Crumbs" and data["points"] == 100
