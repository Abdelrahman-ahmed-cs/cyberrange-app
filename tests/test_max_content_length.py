import io


def test_limit_is_five_megabytes(app):
    assert app.config["MAX_CONTENT_LENGTH"] == 5 * 1024 * 1024


def test_oversized_upload_is_rejected(client, login, csrf_post, db_query):
    login(client, "sara")
    too_big = b"x" * (6 * 1024 * 1024)
    r = csrf_post(client, "/manage/new", {"title": "Too big", "flag": "flag{too_big}", "points": "10",
                                          "file": (io.BytesIO(too_big), "big.bin")})
    assert r.status_code == 413
    assert db_query("SELECT COUNT(*) FROM challenges WHERE title='Too big'")[0][0] == 0


def test_upload_under_the_limit_still_works(client, login, csrf_post, db_query):
    login(client, "sara")
    r = csrf_post(client, "/manage/new", {"title": "Small one", "flag": "flag{small}", "points": "10",
                                          "file": (io.BytesIO(b"tiny"), "tiny.txt")})
    assert r.status_code == 302
    assert db_query("SELECT COUNT(*) FROM challenges WHERE title='Small one'")[0][0] == 1
