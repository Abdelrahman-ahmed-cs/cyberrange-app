def test_non_member_cannot_read_team_activity(client, login, csrf_post):
    login(client, "maya")
    csrf_post(client, "/submit/1", {"flag": "flag{guess}"})
    other = client.application.test_client()
    login(other, "omar")  # captain of team 2, not a member of team 1
    assert other.get("/api/team/1/activity").status_code == 403


def test_activity_omits_submitted_flags(client, login, csrf_post):
    login(client, "maya")
    csrf_post(client, "/submit/1", {"flag": "flag{guess}"})
    csrf_post(client, "/submit/1", {"flag": "flag{cookie_crumbs}"})
    r = client.get("/api/team/1/activity")
    assert r.status_code == 200
    assert len(r.get_json()) == 2
    assert all("submitted_flag" not in row for row in r.get_json())
    assert "flag{" not in r.text
