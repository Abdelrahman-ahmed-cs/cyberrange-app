import io
from pathlib import Path


def test_upload_filename_cannot_escape_upload_dir(app, client, login, csrf_post):
    login(client, "sara")
    csrf_post(client, "/manage/new",
              {"title": "t", "category": "c", "description": "d", "points": "10",
               "flag": "flag{x}", "hint": "h",
               "file": (io.BytesIO(b"owned"), "../escaped.txt")},
              content_type="multipart/form-data")
    uploads = Path(app.config["UPLOAD_FOLDER"])
    assert not (uploads.parent / "escaped.txt").exists()


def test_normal_upload_is_stored_inside_upload_dir(app, client, login, csrf_post):
    login(client, "sara")
    csrf_post(client, "/manage/new",
              {"title": "t", "category": "c", "description": "d", "points": "10",
               "flag": "flag{x}", "hint": "h",
               "file": (io.BytesIO(b"data"), "bundle.txt")},
              content_type="multipart/form-data")
    assert (Path(app.config["UPLOAD_FOLDER"]) / "bundle.txt").read_bytes() == b"data"
