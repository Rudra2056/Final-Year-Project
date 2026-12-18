"""Sign-in for the VulnChronix dashboard: password hashing, the user file,
session tokens and the wrong-password lockout.

This file has no Flask code in it, so every part can be tested on its own.
The web pages that use it live in auth_views.py.

How the pieces fit together:

    password  --hash_password()-->  "scrypt$16384$8$1$<salt>$<hash>"   stored in users.json
    sign in   --check_login()---->   user record, or a LoginError
    success   --make_token()----->   JWT (HS256) put in an HttpOnly cookie
    each page --read_token()----->   user record, or None (then: go to /login)

A token carries the user's "pwv" (password version). Changing or resetting a
password adds 1 to pwv, so every token issued before the change stops working.
"""

import argparse
import fcntl
import getpass
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import jwt

import config

# ---------------------------------------------------------------- settings
SCRYPT_N = 2 ** 14          # CPU/memory cost
SCRYPT_R = 8                # block size
SCRYPT_P = 1                # parallelism
SALT_BYTES = 16
HASH_BYTES = 64
SCRYPT_MAXMEM = 64 * 1024 * 1024   # n=2^14, r=8 needs 16 MiB; leave head room

MIN_PASSWORD = 8
MAX_PASSWORD = 1024         # stops someone posting a 10 MB "password"
USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,32}$")

ROLES = ("admin", "analyst")
TOKEN_ALGORITHM = "HS256"

# One message for a wrong username AND a wrong password, so the page never
# tells an attacker which usernames exist.
BAD_LOGIN = "Wrong username or password."
LOCKED = "Too many wrong passwords. Wait a minute and try again."


class AuthError(ValueError):
    """A rule was broken (bad username, short password, last admin...).
    The message is safe to show on the page."""


class LoginError(AuthError):
    """Sign-in refused. The message is one of BAD_LOGIN or LOCKED."""


def now_iso():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


# ---------------------------------------------------------------- hashing
def _scrypt(password, salt, n, r, p, dklen):
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p,
                          dklen=dklen, maxmem=SCRYPT_MAXMEM)


def hash_password(password):
    """Return a string that stores the scrypt settings, the salt and the hash.
    The plain password is never stored anywhere."""
    salt = os.urandom(SALT_BYTES)
    digest = _scrypt(password, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P, HASH_BYTES)
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${digest.hex()}"


def verify_password(password, stored):
    """True if password matches the stored hash. Compared in constant time."""
    try:
        algo, n, r, p, salt_hex, hash_hex = stored.split("$")
        if algo != "scrypt":
            return False
        expected = bytes.fromhex(hash_hex)
        actual = _scrypt(password, bytes.fromhex(salt_hex), int(n), int(r), int(p), len(expected))
    except (ValueError, AttributeError):
        return False
    return hmac.compare_digest(actual, expected)


def looks_like_hash(stored):
    """True if stored has the shape hash_password() makes:
    scrypt$<n>$<r>$<p>$<salt hex>$<hash hex>. Catches a plain password
    pasted where the hash should go."""
    try:
        algo, n, r, p, salt_hex, hash_hex = stored.split("$")
        int(n), int(r), int(p)
        return algo == "scrypt" and bool(bytes.fromhex(salt_hex)) and bool(bytes.fromhex(hash_hex))
    except (ValueError, AttributeError):
        return False


_dummy_hash = None


def _burn_time(password):
    """For an unknown username, still run scrypt once, so a wrong username
    takes as long as a wrong password and timing does not leak which is which."""
    global _dummy_hash
    if _dummy_hash is None:
        _dummy_hash = hash_password(secrets.token_hex(16))
    verify_password(password, _dummy_hash)


# ---------------------------------------------------------------- rules
def check_username(username):
    if not isinstance(username, str) or not USERNAME_RE.match(username):
        raise AuthError("Username must be 3 to 32 characters: letters, digits, dot, dash or underscore.")
    return username


def check_password(password):
    if not isinstance(password, str) or len(password) < MIN_PASSWORD:
        raise AuthError(f"Password must be at least {MIN_PASSWORD} characters.")
    if len(password) > MAX_PASSWORD:
        raise AuthError(f"Password must be at most {MAX_PASSWORD} characters.")
    return password


def check_role(role):
    if role not in ROLES:
        raise AuthError("Role must be admin or analyst.")
    return role


# ---------------------------------------------------------------- user file
class UserStore:
    """Users kept in one JSON file (git-ignored).

    File layout:
        {"users": [{"username": "...", "hash": "scrypt$...", "role": "admin",
                    "pwv": 1, "created": "...", "last_login": null}, ...]}

    Usernames are stored in lower case, so "Admin" and "admin" are one user.
    Every change takes a file lock and writes a temp file that then replaces
    the old one, so two requests at once cannot half-write the file.
    """

    def __init__(self, path):
        self.path = Path(path)
        self._thread_lock = threading.Lock()

    # -- low level
    def _read(self):
        try:
            with open(self.path, encoding="utf-8") as f:
                return json.load(f).get("users", [])
        except FileNotFoundError:
            return []

    def _write(self, users):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"users": users}, f, indent=2)
        os.replace(tmp, self.path)

    def _change(self, fn):
        """Run fn(users) under a lock, save the list it leaves, return its result."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = self.path.with_suffix(self.path.suffix + ".lock")
        with self._thread_lock, open(lock_path, "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                users = self._read()
                result = fn(users)
                self._write(users)
                return result
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)

    @staticmethod
    def _find(users, username):
        name = (username or "").lower()
        for u in users:
            if u["username"] == name:
                return u
        return None

    # -- reading
    def all(self):
        return sorted(self._read(), key=lambda u: u["username"])

    def count(self):
        return len(self._read())

    def get(self, username):
        return self._find(self._read(), username)

    # -- changing
    def create(self, username, password, role):
        name = check_username(username).lower()
        check_password(password)
        check_role(role)
        record = {"username": name, "hash": hash_password(password), "role": role,
                  "pwv": 1, "created": now_iso(), "last_login": None}

        def add(users):
            if self._find(users, name):
                raise AuthError("That username is already taken.")
            users.append(record)
            return dict(record)
        return self._change(add)

    def create_first_admin(self, username, password):
        """Only works while the file has no users (the first-run setup page)."""
        name = check_username(username).lower()
        check_password(password)
        record = {"username": name, "hash": hash_password(password), "role": "admin",
                  "pwv": 1, "created": now_iso(), "last_login": None}

        def add(users):
            if users:
                raise AuthError("Setup is already done.")
            users.append(record)
            return dict(record)
        return self._change(add)

    def restore_admin(self, username, stored_hash):
        """Add an admin from a ready-made hash, only while the file has no
        users. Returns the record, or None if users already exist (so two
        workers starting at once add it only once)."""
        name = check_username(username).lower()
        if not looks_like_hash(stored_hash):
            raise AuthError("not a password hash")
        record = {"username": name, "hash": stored_hash, "role": "admin",
                  "pwv": 1, "created": now_iso(), "last_login": None}

        def add(users):
            if users:
                return None
            users.append(record)
            return dict(record)
        return self._change(add)

    def set_password(self, username, new_password):
        """Change or reset a password. pwv goes up by 1, which signs the user
        out everywhere their old token was in use."""
        check_password(new_password)
        new_hash = hash_password(new_password)

        def change(users):
            u = self._find(users, username)
            if not u:
                raise AuthError("No such user.")
            u["hash"] = new_hash
            u["pwv"] = int(u.get("pwv", 1)) + 1
            return dict(u)
        return self._change(change)

    def delete(self, username, acting_user):
        """Delete a user. An admin cannot delete themself, and the last admin
        account can never be deleted."""
        def remove(users):
            u = self._find(users, username)
            if not u:
                raise AuthError("No such user.")
            if u["username"] == (acting_user or "").lower():
                raise AuthError("You can't delete your own account.")
            if u["role"] == "admin" and sum(1 for x in users if x["role"] == "admin") <= 1:
                raise AuthError("The last admin account can't be deleted.")
            users.remove(u)
            return u["username"]
        return self._change(remove)

    def touch_login(self, username):
        def touch(users):
            u = self._find(users, username)
            if u:
                u["last_login"] = now_iso()
        self._change(touch)


# ---------------------------------------------------------------- lockout
class Lockout:
    """Counts wrong passwords per username. After 5 in a row the name is
    locked for 60 seconds, even for the right password.

    Unknown usernames are counted too, so a lock message does not reveal
    whether a name exists. The counts live in memory: they reset when the
    server restarts, and each gunicorn worker keeps its own count.
    """

    def __init__(self, attempts=None, seconds=None, clock=time.monotonic):
        self.attempts = attempts or config.LOCKOUT_ATTEMPTS
        self.seconds = seconds or config.LOCKOUT_SECONDS
        self.clock = clock
        self._fails = {}            # name -> [count, locked_until]
        self._lock = threading.Lock()

    def is_locked(self, username):
        name = (username or "").lower()
        with self._lock:
            entry = self._fails.get(name)
            if not entry:
                return False
            if entry[1] and self.clock() >= entry[1]:
                del self._fails[name]       # lock has run out: start again
                return False
            return bool(entry[1])

    def failed(self, username):
        name = (username or "").lower()
        with self._lock:
            if len(self._fails) > 10000:    # keep memory bounded
                self._fails.clear()
            entry = self._fails.setdefault(name, [0, 0])
            entry[0] += 1
            if entry[0] >= self.attempts:
                entry[1] = self.clock() + self.seconds

    def succeeded(self, username):
        with self._lock:
            self._fails.pop((username or "").lower(), None)


def check_login(store, lockout, username, password):
    """Return the user record if username and password are right.
    Raise LoginError(BAD_LOGIN or LOCKED) otherwise."""
    username = (username or "").strip()
    password = password or ""
    if lockout.is_locked(username):
        raise LoginError(LOCKED)
    user = store.get(username) if USERNAME_RE.match(username) else None
    if user is None or len(password) > MAX_PASSWORD:
        _burn_time(password[:MAX_PASSWORD])
        ok = False
    else:
        ok = verify_password(password, user["hash"])
    if not ok:
        lockout.failed(username)
        raise LoginError(BAD_LOGIN)
    lockout.succeeded(username)
    store.touch_login(user["username"])
    return user


# ---------------------------------------------------------------- secret + tokens
def load_secret(path):
    """The signing key for tokens. It is random, made on first run, and kept in
    a git-ignored file (mode 600) next to the database, never in the code.
    VULNCHRONIX_SECRET_KEY in the environment overrides the file."""
    env = os.environ.get("VULNCHRONIX_SECRET_KEY")
    if env:
        return env
    path = Path(path)
    try:
        return path.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        pass
    path.parent.mkdir(parents=True, exist_ok=True)
    key = secrets.token_hex(32)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:             # another worker made it first
        return path.read_text(encoding="utf-8").strip()
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(key)
    return key


def make_token(user, secret, now=None):
    now = int(now if now is not None else time.time())
    claims = {"sub": user["username"], "role": user["role"], "pwv": int(user["pwv"]),
              "iat": now, "exp": now + config.SESSION_HOURS * 3600}
    return jwt.encode(claims, secret, algorithm=TOKEN_ALGORITHM)


def read_token(token, secret, store):
    """Return the current user record for a valid token, else None.

    Checks: signature, expiry, that the user still exists, that the token's
    pwv equals the user's current pwv, and that the role still matches."""
    if not token:
        return None
    try:
        claims = jwt.decode(token, secret, algorithms=[TOKEN_ALGORITHM],
                            options={"require": ["sub", "role", "pwv", "iat", "exp"]})
    except jwt.PyJWTError:
        return None
    user = store.get(claims["sub"])
    if not user or claims["pwv"] != user["pwv"] or claims["role"] != user["role"]:
        return None
    return user


# ---------------------------------------------------------------- admin restore
ADMIN_USER_ENV = "VULNCHRONIX_ADMIN_USER"
ADMIN_HASH_ENV = "VULNCHRONIX_ADMIN_HASH"


def restore_admin_from_env(store, environ=None):
    """Recreate one admin when the user file is empty.

    For hosts whose disk is wiped on every deploy (Render's free plan): set
    VULNCHRONIX_ADMIN_USER and VULNCHRONIX_ADMIN_HASH (made by
    `python auth.py hash-password`) and the admin comes back on each start.
    Only the hash is kept in the setting, never the password. Does nothing if
    neither is set or users already exist. Problems are printed to stderr
    (never the hash itself) and the app still starts, with the setup page."""
    environ = os.environ if environ is None else environ
    username = environ.get(ADMIN_USER_ENV, "").strip()
    stored_hash = environ.get(ADMIN_HASH_ENV, "").strip()
    if not username and not stored_hash:
        return None
    if not username or not stored_hash:
        print(f"admin restore skipped: set both {ADMIN_USER_ENV} and {ADMIN_HASH_ENV}",
              file=sys.stderr)
        return None
    try:
        return store.restore_admin(username, stored_hash)
    except AuthError as exc:
        hint = " (run: python auth.py hash-password)" if "hash" in str(exc) else ""
        print(f"admin restore skipped: {exc}{hint}", file=sys.stderr)
        return None


def main(argv=None):
    parser = argparse.ArgumentParser(description="VulnChronix sign-in helpers.")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("hash-password",
                   help=f"ask for a password and print its hash for {ADMIN_HASH_ENV}")
    parser.parse_args(argv)

    password = getpass.getpass("Admin password: ")
    if password != getpass.getpass("Same again: "):
        print("The two passwords don't match.", file=sys.stderr)
        return 1
    try:
        check_password(password)
    except AuthError as exc:
        print(exc, file=sys.stderr)
        return 1
    print(f"Put this in {ADMIN_HASH_ENV} (it is a hash, not the password):")
    print(hash_password(password))
    return 0


if __name__ == "__main__":
    sys.exit(main())
