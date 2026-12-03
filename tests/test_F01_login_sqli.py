from werkzeug.security import generate_password_hash


def test_crafted_identifier_does_not_log_in(client, csrf_post):
    attacker_hash = generate_password_hash("attackerpw")
    identity = f"nobody' UNION SELECT 1,'a','b','{attacker_hash}','admin' -- "
    csrf_post(client, "/login", {"identity": identity, "password": "attackerpw"})
    assert client.get("/dashboard").status_code == 302  # still redirected to /login


def test_normal_login_by_username_and_email_still_works(client, csrf_post):
    csrf_post(client, "/login", {"identity": "maya", "password": "MayaPass!2026"})
    assert client.get("/dashboard").status_code == 200
    client.get("/logout")
    csrf_post(client, "/login", {"identity": "maya@cyberrange.local", "password": "MayaPass!2026"})
    assert client.get("/dashboard").status_code == 200
