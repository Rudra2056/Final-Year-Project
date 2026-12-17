"""API keys for the VulnChronix REST API.

Keys are created and revoked here, from the command line. The dashboard only lists
them (masked), so it stays read-only.

A key looks like `vcx_` followed by 43 random URL-safe characters (256 bits from
`secrets`). Only its SHA-256 hash is stored; the key itself is printed once, at
creation, and cannot be recovered afterwards. Because the key is long and random,
a plain SHA-256 is enough (a slow password hash is for guessable passwords).

Hosted deployments whose database is read-only or rebuilt on deploy can instead
list key hashes in the environment variable VULNCHRONIX_API_KEY_HASHES as
comma-separated "name:sha256hex" pairs (printed by `create --show-hash`).

Usage:
    python api_keys.py create --name "report-bot"      # prints the key once
    python api_keys.py create --name render --show-hash
    python api_keys.py list
    python api_keys.py revoke 3
"""

import argparse
import hashlib
import hmac
import secrets

import config
import db
from source_util import now


def hash_key(key):
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def _display_prefix(key):
    return key[:len(config.API_KEY_PREFIX) + 6]


def create(name, db_path=None):
    """Create a key. Returns (key, row). The key is not stored and is shown only now."""
    name = (name or "").strip()
    if not name:
        raise ValueError("a key needs a name (who or what will use it)")
    if len(name) > 80:
        raise ValueError("name too long (max 80 characters)")
    key = config.API_KEY_PREFIX + secrets.token_urlsafe(32)
    db.init_db(db_path)
    conn = db.get_connection(db_path)
    try:
        with conn:
            cur = conn.execute(
                "INSERT INTO api_keys (name, prefix, key_hash, created_at) VALUES (?, ?, ?, ?)",
                (name, _display_prefix(key), hash_key(key), now()))
        row = dict(conn.execute("SELECT * FROM api_keys WHERE id = ?", (cur.lastrowid,)).fetchone())
    finally:
        conn.close()
    return key, row


def list_keys(db_path=None):
    """All keys (newest first), without hashes."""
    conn = db.get_connection(db_path)
    try:
        rows = conn.execute(
            """SELECT id, name, prefix, created_at, last_used_at, use_count, revoked_at
               FROM api_keys ORDER BY id DESC""").fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def revoke(key_id, db_path=None):
    """Revoke a key by id. Returns True if an active key was revoked."""
    conn = db.get_connection(db_path)
    try:
        with conn:
            cur = conn.execute("UPDATE api_keys SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                               (now(), int(key_id)))
        return cur.rowcount == 1
    finally:
        conn.close()


def env_keys(raw=None):
    """Key hashes configured in the environment: {hash: name}."""
    raw = config.API_KEY_HASHES_ENV if raw is None else raw
    keys = {}
    for part in (raw or "").split(","):
        part = part.strip()
        if not part:
            continue
        name, _, digest = part.rpartition(":")
        digest = digest.strip().lower()
        if len(digest) == 64 and all(c in "0123456789abcdef" for c in digest):
            keys[digest] = name.strip() or "environment key"
    return keys


def verify(key, db_path=None, env=None):
    """Who a presented key belongs to: {"id", "name", "source"} or None.

    Checks the database first (active keys only), then the environment hashes.
    Records last use for database keys; a read-only database does not block access.
    """
    if not key or not key.startswith(config.API_KEY_PREFIX) or len(key) > 200:
        return None
    digest = hash_key(key)
    conn = db.get_connection(db_path)
    try:
        row = conn.execute("SELECT id, name FROM api_keys WHERE key_hash = ? AND revoked_at IS NULL",
                           (digest,)).fetchone()
        if row:
            try:
                with conn:
                    conn.execute("UPDATE api_keys SET last_used_at = ?, use_count = use_count + 1 WHERE id = ?",
                                 (now(), row["id"]))
            except Exception:
                pass          # usage counting is best effort
            return {"id": row["id"], "name": row["name"], "source": "database"}
    finally:
        conn.close()
    for stored, name in env_keys(env).items():
        if hmac.compare_digest(stored, digest):
            return {"id": None, "name": name, "source": "environment"}
    return None


def main():
    ap = argparse.ArgumentParser(description="Manage VulnChronix API keys.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create", help="create a key (shown once)")
    c.add_argument("--name", required=True)
    c.add_argument("--show-hash", action="store_true",
                   help="also print the hash, for VULNCHRONIX_API_KEY_HASHES on a hosted server")
    sub.add_parser("list", help="list keys (masked)")
    r = sub.add_parser("revoke", help="revoke a key by id")
    r.add_argument("id", type=int)
    args = ap.parse_args()

    if args.cmd == "create":
        key, row = create(args.name)
        print(f"Created key #{row['id']} '{row['name']}'.")
        print(f"\n    {key}\n")
        print("Copy it now: it is not stored and cannot be shown again.")
        print("Send it in a header:  X-API-Key: <key>   or   Authorization: Bearer <key>")
        if args.show_hash:
            print(f"\nFor VULNCHRONIX_API_KEY_HASHES:  {row['name']}:{hash_key(key)}")
    elif args.cmd == "list":
        keys = list_keys()
        if not keys:
            print("No keys. Create one with: python api_keys.py create --name <who>")
        for k in keys:
            state = f"revoked {k['revoked_at'][:10]}" if k["revoked_at"] else "active"
            used = (k["last_used_at"] or "never")[:16].replace("T", " ")
            print(f"  #{k['id']:<3} {k['prefix']}…  {k['name']:<20} {state:<18} "
                  f"uses {k['use_count']:<6} last used {used}")
    elif args.cmd == "revoke":
        print("Revoked." if revoke(args.id) else "No active key with that id.")


if __name__ == "__main__":
    main()
