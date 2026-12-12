import pytest

VALID = {"title": "Valid one", "category": "Web", "description": "a challenge",
         "points": "100", "flag": "flag{valid}", "hint": "a hint"}


def _count(db_query):
    return db_query("SELECT COUNT(*) FROM challenges")[0][0]


@pytest.mark.parametrize("label,override", [
    ("blank title", {"title": "   "}),
    ("blank flag", {"flag": ""}),
    ("zero points", {"points": "0"}),
    ("negative points", {"points": "-5"}),
    ("too many points", {"points": "1001"}),
    ("non-numeric points", {"points": "many"}),
])
def test_invalid_challenge_is_rejected(label, override, client, login, csrf_post, db_query):
    login(client, "sara")
    before = _count(db_query)
    data = dict(VALID)
    data.update(override)

    r = csrf_post(client, "/manage/new", data)

    assert r.status_code == 302
    assert "/manage/new" in r.headers["Location"]
    assert _count(db_query) == before


@pytest.mark.parametrize("points", ["1", "1000"])
def test_boundary_points_are_accepted(points, client, login, csrf_post, db_query):
    login(client, "sara")
    data = dict(VALID)
    data["points"] = points
    data["title"] = "Boundary %s" % points

    r = csrf_post(client, "/manage/new", data)

    assert r.status_code == 302
    assert "/manage" in r.headers["Location"]
    assert db_query("SELECT points FROM challenges WHERE title=?", ("Boundary %s" % points,))[0][0] == int(points)


def test_valid_challenge_is_created(client, login, csrf_post, db_query):
    login(client, "sara")
    before = _count(db_query)
    r = csrf_post(client, "/manage/new", dict(VALID))
    assert r.status_code == 302
    assert _count(db_query) == before + 1
