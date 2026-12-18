"""Shared test helper: a dashboard app with its own throwaway user file,
and a test client that is already signed in."""
import tempfile
from pathlib import Path

import app as webapp

ORIGIN = "http://localhost"     # the Flask test client's own host


def make_app(db_path, tmpdir=None):
    """App whose users.json and secret.key live in a temp folder, never data/."""
    tmpdir = Path(tmpdir or tempfile.mkdtemp())
    return webapp.create_app(db_path, users_path=tmpdir / "users.json",
                             secret_path=tmpdir / "secret.key")


def signed_in_client(db_path, username="tester", password="correct horse", role="admin", tmpdir=None):
    """Create one user and return a test client that has signed in as them."""
    app = make_app(db_path, tmpdir)
    app.extensions["vcx_users"].create(username, password, role)
    client = app.test_client()
    r = client.post("/login", data={"username": username, "password": password},
                    headers={"Origin": ORIGIN})
    assert r.status_code == 302, r.status_code
    return client
