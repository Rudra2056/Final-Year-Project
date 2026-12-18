"""Admin restore: on a host whose disk is wiped on every deploy (Render free
plan), the app recreates one admin from VULNCHRONIX_ADMIN_USER and
VULNCHRONIX_ADMIN_HASH when the user file is empty."""

import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import auth
from tests.helpers import ORIGIN, make_app

PASSWORD = "correct horse battery"


class RestoreCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.hash = auth.hash_password(PASSWORD)     # scrypt is slow: hash once

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.store = auth.UserStore(self.dir / "users.json")

    def tearDown(self):
        self.tmp.cleanup()

    def env(self, user="Admin", hash_=None):
        e = {}
        if user is not None:
            e["VULNCHRONIX_ADMIN_USER"] = user
        if hash_ is not None:
            e["VULNCHRONIX_ADMIN_HASH"] = hash_
        return e


class TestRestoreAdmin(RestoreCase):

    def test_restores_admin_into_empty_store(self):
        user = auth.restore_admin_from_env(self.store, self.env(hash_=self.hash))
        self.assertEqual(user["username"], "admin")
        self.assertEqual(user["role"], "admin")
        stored = self.store.get("admin")
        self.assertEqual(stored["hash"], self.hash)
        self.assertTrue(auth.verify_password(PASSWORD, stored["hash"]))

    def test_restored_admin_can_sign_in(self):
        auth.restore_admin_from_env(self.store, self.env(hash_=self.hash))
        user = auth.check_login(self.store, auth.Lockout(), "admin", PASSWORD)
        self.assertEqual(user["username"], "admin")

    def test_does_nothing_when_users_exist(self):
        self.store.create("alice", "another password", "analyst")
        self.assertIsNone(auth.restore_admin_from_env(self.store, self.env(hash_=self.hash)))
        self.assertEqual([u["username"] for u in self.store.all()], ["alice"])

    def test_runs_once_per_empty_store(self):
        auth.restore_admin_from_env(self.store, self.env(hash_=self.hash))
        self.assertIsNone(auth.restore_admin_from_env(self.store, self.env(hash_=self.hash)))
        self.assertEqual(self.store.count(), 1)

    def test_nothing_set_does_nothing(self):
        self.assertIsNone(auth.restore_admin_from_env(self.store, {}))
        self.assertEqual(self.store.count(), 0)

    def test_only_one_setting_is_refused_with_warning(self):
        for env in (self.env(hash_=None), {"VULNCHRONIX_ADMIN_HASH": self.hash}):
            with mock.patch("sys.stderr", new_callable=io.StringIO) as err:
                self.assertIsNone(auth.restore_admin_from_env(self.store, env))
            self.assertIn("VULNCHRONIX_ADMIN", err.getvalue())
        self.assertEqual(self.store.count(), 0)

    def test_plain_password_instead_of_hash_is_refused(self):
        with mock.patch("sys.stderr", new_callable=io.StringIO) as err:
            self.assertIsNone(auth.restore_admin_from_env(self.store, self.env(hash_=PASSWORD)))
        self.assertIn("not a password hash", err.getvalue())
        self.assertEqual(self.store.count(), 0)

    def test_malformed_hash_is_refused(self):
        for bad in ("scrypt$1$2$3", "md5$16384$8$1$aa$bb", "scrypt$x$8$1$aa$bb", "scrypt$16384$8$1$zz$bb"):
            with mock.patch("sys.stderr", new_callable=io.StringIO):
                self.assertIsNone(auth.restore_admin_from_env(self.store, self.env(hash_=bad)), bad)
        self.assertEqual(self.store.count(), 0)

    def test_bad_username_is_refused(self):
        with mock.patch("sys.stderr", new_callable=io.StringIO) as err:
            self.assertIsNone(auth.restore_admin_from_env(self.store, self.env(user="a b", hash_=self.hash)))
        self.assertIn("Username", err.getvalue())
        self.assertEqual(self.store.count(), 0)

    def test_hash_never_printed(self):
        with mock.patch("sys.stderr", new_callable=io.StringIO) as err, \
             mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            auth.restore_admin_from_env(self.store, self.env(hash_=self.hash))
        self.assertNotIn(self.hash, err.getvalue() + out.getvalue())


class TestRestoreOnStartup(RestoreCase):

    def test_app_start_restores_admin_and_skips_setup(self):
        with mock.patch.dict("os.environ", self.env(hash_=self.hash)):
            app = make_app(self.dir / "t.db", self.dir)
        client = app.test_client()
        r = client.get("/setup")
        self.assertEqual(r.status_code, 302)
        self.assertIn("/login", r.headers["Location"])
        r = client.post("/login", data={"username": "admin", "password": PASSWORD},
                        headers={"Origin": ORIGIN})
        self.assertEqual(r.status_code, 302)
        self.assertNotIn("/login", r.headers["Location"])

    def test_app_start_without_settings_still_shows_setup(self):
        with mock.patch.dict("os.environ", {}, clear=False) as e:
            e.pop("VULNCHRONIX_ADMIN_USER", None)
            e.pop("VULNCHRONIX_ADMIN_HASH", None)
            app = make_app(self.dir / "t.db", self.dir)
        self.assertEqual(app.test_client().get("/setup").status_code, 200)


class TestHashCommand(unittest.TestCase):

    def test_prints_a_hash_that_verifies(self):
        with mock.patch("getpass.getpass", side_effect=[PASSWORD, PASSWORD]), \
             mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            self.assertEqual(auth.main(["hash-password"]), 0)
        printed = out.getvalue().strip().splitlines()[-1]
        self.assertTrue(auth.verify_password(PASSWORD, printed))

    def test_mismatch_and_short_password_fail(self):
        for answers in ([PASSWORD, "different one"], ["short", "short"]):
            with mock.patch("getpass.getpass", side_effect=answers), \
                 mock.patch("sys.stdout", new_callable=io.StringIO), \
                 mock.patch("sys.stderr", new_callable=io.StringIO):
                self.assertEqual(auth.main(["hash-password"]), 1)


if __name__ == "__main__":
    unittest.main()
