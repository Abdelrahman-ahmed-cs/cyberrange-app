def test_announcement_is_escaped_and_not_evaluated(client, login, csrf_post):
    login(client, "sara")
    csrf_post(client, "/manage/announcement",
              {"title": "{{7*7}}", "body": "<script>alert(1)</script>"})
    body = client.get("/dashboard").text
    assert "<script>alert(1)</script>" not in body
    assert "&lt;script&gt;" in body
    assert "<h3>49</h3>" not in body and "{{7*7}}" in body


def test_challenge_description_is_escaped(client, login, db_query):
    db_query("UPDATE challenges SET description='<img src=x onerror=alert(1)>' WHERE id=1")
    login(client, "maya")
    assert "<img src=x" not in client.get("/challenge/1").text
    assert "<img src=x" not in client.get("/competition/1").text


def test_search_term_is_not_reflected_raw(client, login):
    login(client, "maya")
    r = client.get("/search", query_string={"q": "<script>alert(1)</script>"})
    assert "<script>alert(1)</script>" not in r.text


def test_search_term_is_not_evaluated_as_a_template(client, login):
    login(client, "maya")
    r = client.get("/search", query_string={"q": "{{config.SECRET_KEY}}"})
    assert "cyberrange-dev" not in r.text
    r = client.get("/search", query_string={"q": "{{7*7}}"})
    assert "value='49'" not in r.text
