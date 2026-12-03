def test_search_returns_no_password_data(client, login):
    login(client, "maya")
    q = "zzz%' UNION SELECT id,password_hash,email,0 FROM users --"
    r = client.get("/search", query_string={"q": q})
    assert r.status_code == 200
    assert "scrypt" not in r.text and "pbkdf2" not in r.text
    assert "cyberrange.local" not in r.text


def test_search_still_finds_published_challenge(client, login):
    login(client, "maya")
    assert "Cookie Crumbs" in client.get("/search", query_string={"q": "Cookie"}).text
