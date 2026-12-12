def test_unknown_competition_returns_404(client, login):
    login(client, "maya")
    assert client.get("/leaderboard/999").status_code == 404


def test_known_competition_still_renders(client, login):
    login(client, "maya")
    r = client.get("/leaderboard/1")
    assert r.status_code == 200
    assert "NullPointers" in r.text


def test_scores_only_count_challenges_in_that_competition(client, login, db_query):
    login(client, "maya")
    db_query("INSERT INTO competitions(id,name,description,status) VALUES(2,'Spring CTF','second event','open')")
    db_query("""INSERT INTO challenges(id,competition_id,title,category,description,points,flag_hash,hint,is_published)
                VALUES(901,2,'Other event challenge','Web','d',777,'x','h',1)""")
    db_query("INSERT INTO solves(team_id,challenge_id,points_awarded) VALUES(1,901,777)")
    db_query("""INSERT INTO challenges(id,competition_id,title,category,description,points,flag_hash,hint,is_published)
                VALUES(902,1,'Same event challenge','Web','d',555,'x','h',1)""")
    db_query("INSERT INTO solves(team_id,challenge_id,points_awarded) VALUES(2,902,555)")

    body = client.get("/leaderboard/1").text

    assert "555" in body
    assert "777" not in body
