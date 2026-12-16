"""Asset inventory (Feature 4).

A small inventory of the hosts VulnChronix has looked at: IP, hostname, OS,
and two analyst-set 0-100 values - criticality (how important the asset is) and
exposure (how reachable it is). These feed the contextual risk score
(asset_risk.py). Assets can be auto-discovered from a scan (with default,
clearly-flagged values) and then tuned by an analyst from the CLI.

This module writes only to the assets table (a deliberate, local management
action); it never scans or changes a target.
"""

import argparse
from datetime import datetime, timezone

import config
import db


class AssetError(ValueError):
    """Invalid asset input (out-of-range value, unknown level name, ...)."""


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def resolve_level(value, levels, what):
    """Accept either a 0-100 number or a named level (e.g. 'high'). Returns int."""
    if value is None:
        return None
    if isinstance(value, str) and not value.lstrip("-").isdigit():
        key = value.strip().lower()
        if key not in levels:
            raise AssetError(f"unknown {what} level {value!r}; use one of "
                             f"{', '.join(levels)} or a number 0-100")
        return levels[key]
    try:
        n = int(value)
    except (TypeError, ValueError):
        raise AssetError(f"{what} must be a number 0-100 or a level name")
    if not 0 <= n <= 100:
        raise AssetError(f"{what} must be between 0 and 100 (got {n})")
    return n


def criticality_value(value):
    return resolve_level(value, config.ASSET_CRITICALITY_LEVELS, "criticality")


def exposure_value(value):
    return resolve_level(value, config.ASSET_EXPOSURE_LEVELS, "exposure")


def get(ip, db_path=None):
    """Return the asset row for an IP as a dict, or None."""
    conn = db.get_connection(db_path)
    try:
        row = conn.execute("SELECT * FROM assets WHERE ip = ?", (ip,)).fetchone()
    finally:
        conn.close()
    return dict(row) if row else None


def list_assets(db_path=None):
    conn = db.get_connection(db_path)
    try:
        rows = conn.execute("SELECT * FROM assets ORDER BY ip").fetchall()
    finally:
        conn.close()
    return [dict(r) for r in rows]


def upsert(ip, hostname=None, os=None, criticality=None, exposure=None,
           notes=None, reviewed=True, db_path=None):
    """Create or update an asset. Validates criticality/exposure. Returns the row.

    Only the fields you pass are changed; the rest are kept. Setting any field by
    an analyst marks the asset reviewed unless reviewed=False is passed.
    """
    if not ip:
        raise AssetError("ip is required")
    crit = criticality_value(criticality)
    expo = exposure_value(exposure)
    db.init_db(db_path)
    conn = db.get_connection(db_path)
    now = _now()
    try:
        existing = conn.execute("SELECT * FROM assets WHERE ip = ?", (ip,)).fetchone()
        with conn:
            if existing is None:
                conn.execute(
                    """INSERT INTO assets (ip, hostname, os, criticality, exposure,
                                           reviewed, notes, created_at, updated_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (ip, hostname, os,
                     crit if crit is not None else config.ASSET_DEFAULT_CRITICALITY,
                     expo if expo is not None else config.ASSET_DEFAULT_EXPOSURE,
                     int(reviewed), notes, now, now))
            else:
                conn.execute(
                    """UPDATE assets SET
                         hostname = COALESCE(?, hostname),
                         os = COALESCE(?, os),
                         criticality = COALESCE(?, criticality),
                         exposure = COALESCE(?, exposure),
                         notes = COALESCE(?, notes),
                         reviewed = ?, updated_at = ?
                       WHERE ip = ?""",
                    (hostname, os, crit, expo, notes,
                     int(reviewed or existing["reviewed"]), now, ip))
    finally:
        conn.close()
    return get(ip, db_path)


def discover_from_scan(scan_id, db_path=None):
    """Create inventory stubs for every host seen in a scan's services.

    New assets get default (unreviewed) criticality/exposure; existing assets are
    left untouched (their analyst-set values and reviewed flag are preserved).
    Returns the number of new assets created.
    """
    db.init_db(db_path)
    conn = db.get_connection(db_path)
    now = _now()
    try:
        hosts = [r[0] for r in conn.execute(
            "SELECT DISTINCT host FROM services WHERE scan_id = ?", (scan_id,)).fetchall()]
        before = conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0]
        with conn:
            for host in hosts:
                conn.execute(
                    """INSERT OR IGNORE INTO assets
                       (ip, criticality, exposure, reviewed, created_at, updated_at)
                       VALUES (?, ?, ?, 0, ?, ?)""",
                    (host, config.ASSET_DEFAULT_CRITICALITY,
                     config.ASSET_DEFAULT_EXPOSURE, now, now))
        after = conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0]
    finally:
        conn.close()
    return after - before


def services_for(ip, db_path=None):
    """Open services seen for an IP in its most recent scan (derived, not stored)."""
    conn = db.get_connection(db_path)
    try:
        scan = conn.execute(
            """SELECT scan_id FROM services WHERE host = ?
               ORDER BY scan_id DESC LIMIT 1""", (ip,)).fetchone()
        if not scan:
            return []
        rows = conn.execute(
            """SELECT port, protocol, service, product, version FROM services
               WHERE scan_id = ? AND host = ? ORDER BY port""",
            (scan["scan_id"], ip)).fetchall()
    finally:
        conn.close()
    return [dict(r) for r in rows]


def resolve_asset(ip, db_path=None):
    """Return (criticality, exposure, known) for an IP, falling back to the
    configured defaults (known=False) when there is no inventory record."""
    row = get(ip, db_path)
    if row is None:
        return config.ASSET_DEFAULT_CRITICALITY, config.ASSET_DEFAULT_EXPOSURE, False
    return row["criticality"], row["exposure"], True


def main():
    ap = argparse.ArgumentParser(description="Manage the asset inventory.")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("list", help="list assets")
    p_set = sub.add_parser("set", help="create or update an asset")
    p_set.add_argument("ip")
    p_set.add_argument("--hostname")
    p_set.add_argument("--os")
    p_set.add_argument("--criticality", help="0-100 or low/medium/high/critical")
    p_set.add_argument("--exposure", help="0-100 or isolated/internal/restricted/dmz/internet")
    p_set.add_argument("--notes")
    p_disc = sub.add_parser("discover", help="add stubs for every host in a scan")
    p_disc.add_argument("scan_id", type=int)
    args = ap.parse_args()
    db.init_db()

    if args.cmd == "list":
        rows = list_assets()
        if not rows:
            print("No assets. Run: python assets.py discover <scan_id>")
        for a in rows:
            flag = "" if a["reviewed"] else "  (defaults, not reviewed)"
            print(f"  {a['ip']:<16} crit={a['criticality']:<3} expo={a['exposure']:<3} "
                  f"{a['hostname'] or ''} {a['os'] or ''}{flag}")
    elif args.cmd == "set":
        try:
            a = upsert(args.ip, hostname=args.hostname, os=args.os,
                       criticality=args.criticality, exposure=args.exposure, notes=args.notes)
        except AssetError as e:
            raise SystemExit(f"error: {e}")
        print(f"Saved {a['ip']}: criticality={a['criticality']} exposure={a['exposure']}")
    elif args.cmd == "discover":
        n = discover_from_scan(args.scan_id)
        print(f"Added {n} new asset(s) from scan {args.scan_id}.")
    else:
        ap.print_help()


if __name__ == "__main__":
    main()
