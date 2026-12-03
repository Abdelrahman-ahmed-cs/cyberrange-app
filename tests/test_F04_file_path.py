def test_file_route_refuses_paths_outside_upload_dir(app, client, login):
    from pathlib import Path
    Path(app.config["UPLOAD_FOLDER"]).parent.joinpath("secret.txt").write_text("TOP-SECRET")
    login(client, "maya")
    for url in ("/challenge-file/../secret.txt", "/challenge-file/%2e%2e/secret.txt",
                "/challenge-file/..%2fsecret.txt"):
        r = client.get(url)
        assert "TOP-SECRET" not in r.get_data(as_text=True), url
        assert r.status_code in (400, 403, 404), url


def test_file_route_serves_real_upload(client, login):
    login(client, "maya")
    r = client.get("/challenge-file/evidence_readme.txt")
    assert r.status_code == 200 and b"evidence" in r.data
