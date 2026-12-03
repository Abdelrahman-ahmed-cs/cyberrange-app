def test_only_published_challenges_are_listed(client, login):
    login(client, "maya")
    body = client.get("/competition/1").text
    assert "Cookie Crumbs" in body and "Hidden in Plain Sight" in body
    assert "Team Spirit" not in body and "The Scorekeeper" not in body


def test_unpublished_challenge_is_not_reachable(client, login, csrf_post, db_query):
    login(client, "maya")
    assert client.get("/challenge/3").status_code == 404
    assert client.get("/api/challenge/4").status_code == 404
    assert "Team Spirit" not in client.get("/search", query_string={"q": "Team"}).text
    csrf_post(client, "/submit/3", {"flag": "flag{teams_need_boundaries}"})
    assert db_query("SELECT COUNT(*) FROM solves")[0][0] == 0


def test_staff_can_still_see_unpublished(client, login):
    login(client, "sara")
    assert "Team Spirit" in client.get("/competition/1").text
