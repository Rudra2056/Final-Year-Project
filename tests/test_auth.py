"""Tests for sign-in and roles (auth.py and auth_views.py).

Run just these with:  python -m unittest tests.test_auth -v
"""
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import jwt

import auth
import config
from tests.helpers import ORIGIN, make_app

GOOD = "correct horse"


class TestHashing(unittest.TestCase):

    def test_hash_format_and_settings(self):
        h = auth.hash_password(GOOD)
        algo, n, r, p, salt, digest = h.split("$")
        self.assertEqual((algo, n, r, p), ("scrypt", "16384", "8", "1"))
        self.assertEqual(len(bytes.fromhex(salt)), 16)       # 16-byte salt
        self.assertNotIn(GOOD, h)                             # no plain text

    def test_same_password_gets_a_different_salt(self):
        self.assertNotEqual(auth.hash_password(GOOD), auth.hash_password(GOOD))

    def test_verify(self):
        h = auth.hash_password(GOOD)
        self.assertTrue(auth.verify_password(GOOD, h))
        self.assertFalse(auth.verify_password("wrong horse", h))
        self.assertFalse(auth.verify_password(GOOD, "garbage"))
        self.assertFalse(auth.verify_password(GOOD, "md5$1$1$1$00$00"))

    def test_compare_is_constant_time(self):
        h = auth.hash_password(GOOD)
        with mock.patch("auth.hmac.compare_digest", wraps=auth.hmac.compare_digest) as cmp:
            auth.verify_password(GOOD, h)
        cmp.assert_called_once()


class StoreCase(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "users.json"
        self.store = auth.UserStore(self.path)


class TestUserStore(StoreCase):

    def test_file_holds_only_the_agreed_fields_and_no_password(self):
        self.store.create("Alice", GOOD, "analyst")
        raw = self.path.read_text()
        self.assertNotIn(GOOD, raw)
        user = json.loads(raw)["users"][0]
        self.assertEqual(set(user), {"username", "hash", "role", "pwv", "created", "last_login"})
        self.assertEqual(user["username"], "alice")           # stored lower case
        self.assertEqual(user["pwv"], 1)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_rules(self):
        for bad in ("ab", "a" * 33, "bad name", "semi;colon", "émile"):
            with self.assertRaises(auth.AuthError, msg=bad):
                self.store.create(bad, GOOD, "analyst")
        with self.assertRaises(auth.AuthError):
            self.store.create("bob", "short7!", "analyst")    # 7 characters
        with self.assertRaises(auth.AuthError):
            self.store.create("bob", GOOD, "root")
        self.store.create("b.o-b_1", "exactly8", "analyst")  # edge cases that are fine
        with self.assertRaises(auth.AuthError):
            self.store.create("B.O-B_1", GOOD, "analyst")    # same name, other case

    def test_first_admin_only_once(self):
        self.store.create_first_admin("root", GOOD)
        with self.assertRaises(auth.AuthError):
            self.store.create_first_admin("other", GOOD)
        self.assertEqual(self.store.get("root")["role"], "admin")

    def test_set_password_bumps_pwv(self):
        self.store.create("alice", GOOD, "analyst")
        user = self.store.set_password("alice", "new password")
        self.assertEqual(user["pwv"], 2)
        self.assertTrue(auth.verify_password("new password", self.store.get("alice")["hash"]))

    def test_cannot_delete_self(self):
        self.store.create("root", GOOD, "admin")
        self.store.create("root2", GOOD, "admin")
        with self.assertRaisesRegex(auth.AuthError, "own account"):
            self.store.delete("root", acting_user="root")

    def test_last_admin_cannot_be_deleted(self):
        self.store.create("root", GOOD, "admin")
        self.store.create("ana", GOOD, "analyst")
        with self.assertRaisesRegex(auth.AuthError, "last admin"):
            self.store.delete("root", acting_user="ana")
        self.assertIsNotNone(self.store.get("root"))
        # With a second admin, one of them can go.
        self.store.create("root2", GOOD, "admin")
        self.store.delete("root", acting_user="root2")
        self.assertIsNone(self.store.get("root"))


class TestLoginAndLockout(StoreCase):

    def setUp(self):
        super().setUp()
        self.store.create("alice", GOOD, "analyst")
        self.now = [1000.0]
        self.lock = auth.Lockout(attempts=5, seconds=60, clock=lambda: self.now[0])

    def login(self, username="alice", password=GOOD):
        return auth.check_login(self.store, self.lock, username, password)

    def test_success_sets_last_login(self):
        self.assertEqual(self.login()["username"], "alice")
        self.assertIsNotNone(self.store.get("alice")["last_login"])

    def test_wrong_user_and_wrong_password_say_the_same_thing(self):
        with self.assertRaises(auth.LoginError) as a:
            self.login(password="wrong horse")
        with self.assertRaises(auth.LoginError) as b:
            self.login(username="nobody")
        self.assertEqual(str(a.exception), str(b.exception))
        self.assertEqual(str(a.exception), auth.BAD_LOGIN)

    def test_five_wrong_passwords_lock_for_60_seconds(self):
        for _ in range(4):
            with self.assertRaises(auth.LoginError):
                self.login(password="wrong horse")
        self.login()                                  # 4 wrong, then right: fine, count resets
        for _ in range(5):
            with self.assertRaisesRegex(auth.LoginError, "Wrong"):
                self.login(password="wrong horse")
        with self.assertRaisesRegex(auth.LoginError, "Too many"):
            self.login()                              # even the right password is refused
        self.now[0] += 59
        with self.assertRaisesRegex(auth.LoginError, "Too many"):
            self.login()
        self.now[0] += 2                              # 61 s later: unlocked
        self.assertEqual(self.login()["username"], "alice")

    def test_unknown_usernames_lock_the_same_way(self):
        # So the lock message can't be used to find out which names exist.
        for _ in range(5):
            with self.assertRaises(auth.LoginError):
                self.login(username="ghost")
        with self.assertRaisesRegex(auth.LoginError, "Too many"):
            self.login(username="ghost")


class TestTokens(StoreCase):

    def setUp(self):
        super().setUp()
        self.secret = "s" * 64
        self.user = self.store.create("alice", GOOD, "analyst")

    def test_claims(self):
        claims = jwt.decode(auth.make_token(self.user, self.secret), self.secret, algorithms=["HS256"])
        self.assertEqual(claims["sub"], "alice")
        self.assertEqual(claims["role"], "analyst")
        self.assertEqual(claims["pwv"], 1)
        self.assertEqual(claims["exp"] - claims["iat"], 8 * 3600)

    def test_valid_token(self):
        token = auth.make_token(self.user, self.secret)
        self.assertEqual(auth.read_token(token, self.secret, self.store)["username"], "alice")

    def test_expired_token_is_refused(self):
        old = auth.make_token(self.user, self.secret, now=time.time() - 8 * 3600 - 5)
        self.assertIsNone(auth.read_token(old, self.secret, self.store))

    def test_wrong_secret_or_tampered_or_none_alg_is_refused(self):
        token = auth.make_token(self.user, self.secret)
        self.assertIsNone(auth.read_token(token, "o" * 64, self.store))
        self.assertIsNone(auth.read_token(token[:-2] + "xx", self.secret, self.store))
        forged = jwt.encode({"sub": "alice", "role": "admin", "pwv": 1, "iat": 1, "exp": 2 ** 31},
                            key=None, algorithm="none")
        self.assertIsNone(auth.read_token(forged, self.secret, self.store))
        self.assertIsNone(auth.read_token("", self.secret, self.store))

    def test_password_change_revokes_old_tokens(self):
        token = auth.make_token(self.user, self.secret)
        self.store.set_password("alice", "new password")
        self.assertIsNone(auth.read_token(token, self.secret, self.store))

    def test_deleted_user_token_is_refused(self):
        self.store.create("root", GOOD, "admin")
        token = auth.make_token(self.user, self.secret)
        self.store.delete("alice", acting_user="root")
        self.assertIsNone(auth.read_token(token, self.secret, self.store))

    def test_secret_is_made_once_and_kept_private(self):
        path = Path(self.tmp.name) / "secret.key"
        with mock.patch.dict("os.environ", {}, clear=False) as env:
            env.pop("VULNCHRONIX_SECRET_KEY", None)
            first = auth.load_secret(path)
            self.assertEqual(auth.load_secret(path), first)
        self.assertEqual(len(first), 64)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)


class WebCase(unittest.TestCase):
    """A real app (empty CVE database) with throwaway user and secret files."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.app = make_app(Path(self.tmp.name) / "t.db", self.tmp.name)
        self.store = self.app.extensions["vcx_users"]
        self.client = self.app.test_client()

    def post(self, url, data=None, client=None, origin=ORIGIN):
        headers = {"Origin": origin} if origin else {}
        return (client or self.client).post(url, data=data or {}, headers=headers)

    def sign_in(self, username, password=GOOD, client=None):
        return self.post("/login", {"username": username, "password": password}, client=client)

    def cookie(self, client=None):
        c = (client or self.client).get_cookie(config.SESSION_COOKIE)
        return c.value if c else None


class TestFirstRun(WebCase):

    def test_everything_goes_to_setup_until_an_admin_exists(self):
        for path in ("/", "/cves", "/login", "/users"):
            r = self.client.get(path)
            self.assertEqual((r.status_code, r.headers["Location"]), (302, "/setup"), path)
        self.assertEqual(self.client.get("/setup").status_code, 200)

    def test_setup_creates_the_first_admin_and_signs_in(self):
        r = self.post("/setup", {"username": "root", "password": GOOD, "confirm": GOOD})
        self.assertEqual(r.status_code, 302)
        self.assertEqual(self.store.get("root")["role"], "admin")
        self.assertEqual(self.client.get("/").status_code, 200)
        # Setup is closed from now on.
        self.assertEqual(self.client.get("/setup").headers["Location"], "/login")
        self.post("/setup", {"username": "evil", "password": GOOD, "confirm": GOOD})
        self.assertIsNone(self.store.get("evil"))

    def test_remote_setup_needs_the_setup_token(self):
        remote = {"REMOTE_ADDR": "203.0.113.9"}
        with mock.patch.dict("os.environ", {"VULNCHRONIX_SETUP_TOKEN": ""}):
            r = self.client.post("/setup", data={"username": "root", "password": GOOD, "confirm": GOOD},
                                 headers={"Origin": ORIGIN}, environ_base=remote)
            self.assertIn("turned off", r.get_data(as_text=True))
        with mock.patch.dict("os.environ", {"VULNCHRONIX_SETUP_TOKEN": "t0ken-value"}):
            self.client.post("/setup", data={"username": "root", "password": GOOD, "confirm": GOOD,
                                              "setup_token": "nope"},
                             headers={"Origin": ORIGIN}, environ_base=remote)
            self.assertEqual(self.store.count(), 0)
            self.client.post("/setup", data={"username": "root", "password": GOOD, "confirm": GOOD,
                                              "setup_token": "t0ken-value"},
                             headers={"Origin": ORIGIN}, environ_base=remote)
            self.assertEqual(self.store.count(), 1)


class TestSignInPages(WebCase):

    def setUp(self):
        super().setUp()
        self.store.create("root", GOOD, "admin")
        self.store.create("ana", GOOD, "analyst")

    def test_login_success_sets_a_strict_httponly_cookie(self):
        r = self.sign_in("ana")
        self.assertEqual(r.status_code, 302)
        header = r.headers["Set-Cookie"]
        self.assertIn(f"{config.SESSION_COOKIE}=", header)
        self.assertIn("HttpOnly", header)
        self.assertIn("SameSite=Strict", header)
        self.assertIn("Path=/", header)
        self.assertEqual(self.client.get("/").status_code, 200)

    def test_login_failure_same_message_and_no_cookie(self):
        a = self.sign_in("ana", "wrong horse")
        b = self.sign_in("nobody", "wrong horse")
        self.assertEqual((a.status_code, b.status_code), (401, 401))
        self.assertIn(auth.BAD_LOGIN, a.get_data(as_text=True))
        self.assertIn(auth.BAD_LOGIN, b.get_data(as_text=True))
        self.assertIsNone(self.cookie())

    def test_lockout_through_the_page(self):
        for _ in range(5):
            self.sign_in("ana", "wrong horse")
        r = self.sign_in("ana")
        self.assertIn("Too many wrong passwords", r.get_data(as_text=True))
        self.assertIsNone(self.cookie())

    def test_pages_redirect_to_login_with_safe_next(self):
        r = self.client.get("/cves?band=HIGH")
        self.assertEqual(r.status_code, 302)
        self.assertEqual(r.headers["Location"], "/login?next=/cves?band%3DHIGH")
        r = self.post("/login?next=/cves?band%3DHIGH", {"username": "ana", "password": GOOD})
        self.assertEqual(r.headers["Location"], "/cves?band=HIGH")

    def test_next_cannot_leave_the_app(self):
        for bad in ("https://evil.example/", "//evil.example/x", "/\\evil.example",
                    "javascript:alert(1)", "/no-such-page", "/logout", "http:/evil"):
            c = self.app.test_client()
            r = self.post("/login", {"username": "ana", "password": GOOD, "next": bad}, client=c)
            self.assertEqual(r.headers["Location"], "/", bad)

    def test_api_without_sign_in_or_key_is_401_json(self):
        r = self.client.get("/api/v1/cves")
        self.assertEqual(r.status_code, 401)
        self.assertIn("error", r.get_json())

    def test_json_request_without_sign_in_is_401_json(self):
        r = self.client.get("/cves", headers={"Accept": "application/json"})
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.get_json()["error"]["code"], "not_signed_in")

    def test_expired_cookie_sends_you_to_login(self):
        user = self.store.get("ana")
        old = auth.make_token(user, self.app.extensions["vcx_secret"], now=time.time() - 9 * 3600)
        self.client.set_cookie(config.SESSION_COOKIE, old)
        r = self.client.get("/")
        self.assertEqual(r.status_code, 302)
        self.assertTrue(r.headers["Location"].startswith("/login"))

    def test_logout_is_post_only_and_clears_the_cookie(self):
        self.sign_in("ana")
        self.assertEqual(self.client.get("/logout").status_code, 405)
        r = self.post("/logout")
        self.assertEqual(r.status_code, 302)
        self.assertIsNone(self.cookie())
        self.assertEqual(self.client.get("/").status_code, 302)


class TestRoles(WebCase):

    def setUp(self):
        super().setUp()
        self.store.create("root", GOOD, "admin")
        self.store.create("ana", GOOD, "analyst")

    def test_analyst_gets_403_on_users(self):
        self.sign_in("ana")
        self.assertEqual(self.client.get("/users").status_code, 403)
        self.assertEqual(self.post("/users/add", {"username": "x1x", "password": GOOD,
                                                  "role": "admin"}).status_code, 403)
        self.assertEqual(self.post("/users/root/delete").status_code, 403)
        self.assertEqual(self.post("/users/root/reset", {"password": "hijacked1"}).status_code, 403)
        self.assertIsNone(self.store.get("x1x"))
        self.assertTrue(auth.verify_password(GOOD, self.store.get("root")["hash"]))
        r = self.client.get("/users", headers={"Accept": "application/json"})
        self.assertEqual((r.status_code, r.get_json()["error"]["code"]), (403, "forbidden"))

    def test_admin_adds_resets_and_deletes(self):
        self.sign_in("root")
        self.assertEqual(self.client.get("/users").status_code, 200)
        self.post("/users/add", {"username": "newbie", "password": GOOD, "role": "analyst"})
        self.assertEqual(self.store.get("newbie")["role"], "analyst")
        self.post("/users/newbie/reset", {"password": "brand new pw"})
        self.assertEqual(self.store.get("newbie")["pwv"], 2)
        self.post("/users/newbie/delete")
        self.assertIsNone(self.store.get("newbie"))

    def test_admin_cannot_delete_self_through_the_page(self):
        self.sign_in("root")
        r = self.post("/users/root/delete")
        self.assertEqual(r.status_code, 400)
        self.assertIn("own account", r.get_data(as_text=True))
        self.assertIsNotNone(self.store.get("root"))

    def test_reset_by_admin_ends_the_users_sessions(self):
        ana = self.app.test_client()
        self.sign_in("ana", client=ana)
        self.assertEqual(ana.get("/").status_code, 200)
        self.sign_in("root")
        self.post("/users/ana/reset", {"password": "reset by admin"})
        self.assertEqual(ana.get("/").status_code, 302)          # signed out at once


class TestAccount(WebCase):

    def setUp(self):
        super().setUp()
        self.store.create("ana", GOOD, "analyst")

    def test_change_needs_the_current_password(self):
        self.sign_in("ana")
        r = self.post("/account", {"current": "wrong horse", "new": "new password", "confirm": "new password"})
        self.assertEqual(r.status_code, 400)
        self.assertTrue(auth.verify_password(GOOD, self.store.get("ana")["hash"]))

    def test_change_ends_other_sessions_but_keeps_this_one(self):
        other = self.app.test_client()
        self.sign_in("ana", client=other)
        self.sign_in("ana")
        r = self.post("/account", {"current": GOOD, "new": "new password", "confirm": "new password"})
        self.assertEqual(r.status_code, 302)
        self.assertEqual(self.store.get("ana")["pwv"], 2)
        self.assertEqual(self.client.get("/").status_code, 200)   # this browser: fresh token
        self.assertEqual(other.get("/").status_code, 302)         # the other one: signed out

    def test_short_new_password_is_refused(self):
        self.sign_in("ana")
        r = self.post("/account", {"current": GOOD, "new": "short", "confirm": "short"})
        self.assertEqual(r.status_code, 400)
        self.assertEqual(self.store.get("ana")["pwv"], 1)


class TestOriginCheck(WebCase):

    def setUp(self):
        super().setUp()
        self.store.create("root", GOOD, "admin")

    def test_post_without_or_with_foreign_origin_is_403(self):
        for origin in (None, "https://evil.example", "http://localhost.evil.example", "null"):
            r = self.post("/login", {"username": "root", "password": GOOD}, origin=origin)
            self.assertEqual(r.status_code, 403, origin)
        self.assertIsNone(self.cookie())

    def test_cross_site_admin_action_is_refused_even_when_signed_in(self):
        self.sign_in("root")
        r = self.post("/users/add", {"username": "planted", "password": GOOD, "role": "admin"},
                      origin="https://evil.example")
        self.assertEqual(r.status_code, 403)
        self.assertIsNone(self.store.get("planted"))

    def test_same_origin_post_is_allowed(self):
        self.assertEqual(self.sign_in("root").status_code, 302)


if __name__ == "__main__":
    unittest.main()
