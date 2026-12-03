def test_repeating_correct_flag_does_not_add_points(client, login, csrf_post, db_query):
    login(client, "maya")
    for _ in range(3):
        csrf_post(client, "/submit/1", {"flag": "flag{cookie_crumbs}"})
    assert db_query("SELECT COUNT(*) FROM solves WHERE team_id=1 AND challenge_id=1")[0][0] == 1
    assert db_query("SELECT SUM(points_awarded) FROM solves WHERE team_id=1")[0][0] == 100
    assert "<td>NullPointers</td><td>100</td>" in client.get("/leaderboard/1").text


def test_first_correct_solve_still_scores(client, login, csrf_post, db_query):
    login(client, "omar")
    csrf_post(client, "/submit/2", {"flag": "flag{metadata_matters}"})
    assert db_query("SELECT SUM(points_awarded) FROM solves WHERE team_id=2")[0][0] == 150
