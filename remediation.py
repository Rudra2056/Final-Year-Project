"""Remediation management (Feature 3).

A safe, analyst-driven workflow for acting on findings. For a (CVE, host, port)
it tracks a status, a priority, notes and a full change history, and it surfaces
*authoritative* advisory links so an analyst can find the real fix.

Deliberate safety properties (match the spec):
  * This is a local CLI workflow. The read-only dashboard is not given a write
    interface; it only displays remediation state.
  * A finding is NEVER auto-resolved because a later scan did not see it.
    Resolution is an explicit, recorded action.
  * No patch versions or vendor recommendations are invented. The tool links to
    NVD and (where applicable) CISA KEV's required action, and clearly separates
    those authoritative references from generic mitigation advice.
  * It never installs patches or touches a target.

Writes only to the remediation and remediation_history tables.
"""

import argparse
from datetime import datetime, timezone

import config
import db
import risk


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def valid_status(status):
    return status in config.REMEDIATION_STATUSES


def priority_for(risk_score, confidence):
    """Map risk band + confidence to P1..P4 (P1 = most urgent).

    Heuristic: start from the global risk band, then drop one level for an
    unverified ('possible') match so a low-confidence finding is never shown as
    top priority. Documented as a heuristic, not a validated ranking.
    """
    band = risk.band_for(risk_score or 0)
    base = {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4}[band]
    if confidence == "possible":
        base = min(4, base + 1)
    return f"P{base}"


def advisory_refs(cve_id, db_path=None):
    """Authoritative references for fixing a CVE. Never fabricates patch versions.

    Returns a list of {source, kind, url, detail}, where kind is
    'authoritative' (an official page/action) or 'context' (exploit evidence).
    """
    conn = db.get_connection(db_path)
    try:
        kev = conn.execute("SELECT * FROM kev WHERE cve_id = ?", (cve_id,)).fetchone()
        exploit_urls = [r["url"] for r in conn.execute(
            "SELECT DISTINCT url FROM exploits WHERE cve_id = ? AND url IS NOT NULL AND url != ''",
            (cve_id,)).fetchall()]
    finally:
        conn.close()

    refs = [{
        "source": "NVD", "kind": "authoritative",
        "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        "detail": "Official CVE record, CVSS and vendor/advisory references."}]
    if kev:
        refs.append({
            "source": "CISA KEV", "kind": "authoritative",
            "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            "detail": kev["required_action"] or "Listed as known exploited; apply vendor guidance."})
    for url in exploit_urls:
        refs.append({"source": "Exploit evidence", "kind": "context", "url": url,
                     "detail": "Public exploit reference (for prioritisation, not a fix)."})
    refs.append({
        "source": "Vendor advisory", "kind": "guidance", "url": None,
        "detail": "Consult the vendor's official security advisory for the patched "
                  "version. VulnChronix does not assert a specific patch version."})
    return refs


def get(cve_id, host, port, db_path=None):
    conn = db.get_connection(db_path)
    try:
        row = conn.execute(
            "SELECT * FROM remediation WHERE cve_id = ? AND host = ? AND port IS ?",
            (cve_id, host, port)).fetchone()
    finally:
        conn.close()
    return dict(row) if row else None


def open_item(cve_id, host, port=None, priority=None, db_path=None):
    """Create a remediation record (status Open) if one does not exist. Returns the row."""
    db.init_db(db_path)
    existing = get(cve_id, host, port, db_path)
    if existing:
        return existing
    now = _now()
    conn = db.get_connection(db_path)
    try:
        with conn:
            cur = conn.execute(
                """INSERT INTO remediation (cve_id, host, port, status, priority,
                                            created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (cve_id, host, port, config.REMEDIATION_DEFAULT_STATUS, priority, now, now))
            conn.execute(
                """INSERT INTO remediation_history (remediation_id, old_status, new_status,
                                                    note, changed_at)
                   VALUES (?, NULL, ?, ?, ?)""",
                (cur.lastrowid, config.REMEDIATION_DEFAULT_STATUS, "opened", now))
    finally:
        conn.close()
    return get(cve_id, host, port, db_path)


def set_status(cve_id, host, port, new_status, note=None, assignee=None, db_path=None):
    """Change a finding's remediation status, recording the change in history.

    Raises ValueError for an unknown status. Creates the record (Open) first if
    it does not exist. Never called automatically by a scan.
    """
    if not valid_status(new_status):
        raise ValueError(f"unknown status {new_status!r}; use one of "
                         f"{', '.join(config.REMEDIATION_STATUSES)}")
    item = get(cve_id, host, port, db_path) or open_item(cve_id, host, port, db_path=db_path)
    now = _now()
    conn = db.get_connection(db_path)
    try:
        with conn:
            conn.execute(
                """UPDATE remediation SET status = ?, updated_at = ?,
                       assignee = COALESCE(?, assignee),
                       notes = COALESCE(?, notes)
                   WHERE id = ?""",
                (new_status, now, assignee, note, item["id"]))
            conn.execute(
                """INSERT INTO remediation_history (remediation_id, old_status, new_status,
                                                    note, changed_at)
                   VALUES (?, ?, ?, ?, ?)""",
                (item["id"], item["status"], new_status, note, now))
    finally:
        conn.close()
    return get(cve_id, host, port, db_path)


def history(cve_id, host, port, db_path=None):
    item = get(cve_id, host, port, db_path)
    if not item:
        return []
    conn = db.get_connection(db_path)
    try:
        rows = conn.execute(
            """SELECT old_status, new_status, note, changed_at FROM remediation_history
               WHERE remediation_id = ? ORDER BY id""", (item["id"],)).fetchall()
    finally:
        conn.close()
    return [dict(r) for r in rows]


def list_items(status=None, db_path=None):
    conn = db.get_connection(db_path)
    try:
        if status:
            rows = conn.execute(
                "SELECT * FROM remediation WHERE status = ? ORDER BY priority, cve_id",
                (status,)).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM remediation ORDER BY priority, cve_id").fetchall()
    finally:
        conn.close()
    return [dict(r) for r in rows]


def summary(db_path=None):
    """Count of remediation items per status (all statuses present, even at 0)."""
    conn = db.get_connection(db_path)
    try:
        counts = dict(conn.execute(
            "SELECT status, COUNT(*) FROM remediation GROUP BY status").fetchall())
    finally:
        conn.close()
    return {s: counts.get(s, 0) for s in config.REMEDIATION_STATUSES}


def main():
    ap = argparse.ArgumentParser(description="Remediation management (local, analyst-driven).")
    sub = ap.add_subparsers(dest="cmd")
    p_list = sub.add_parser("list", help="list remediation items")
    p_list.add_argument("--status", help="filter by status")
    p_open = sub.add_parser("open", help="open a remediation item")
    for p in (p_open,):
        p.add_argument("cve_id"); p.add_argument("host"); p.add_argument("port", nargs="?", type=int)
    p_set = sub.add_parser("status", help="set a remediation status")
    p_set.add_argument("cve_id"); p_set.add_argument("host"); p_set.add_argument("port", type=int, nargs="?")
    p_set.add_argument("new_status")
    p_set.add_argument("--note"); p_set.add_argument("--assignee")
    p_refs = sub.add_parser("refs", help="show authoritative advisory links for a CVE")
    p_refs.add_argument("cve_id")
    args = ap.parse_args()
    db.init_db()

    if args.cmd == "list":
        rows = list_items(args.status)
        if not rows:
            print("No remediation items.")
        for r in rows:
            where = f"{r['host']}:{r['port']}" if r["port"] else r["host"]
            print(f"  [{r['priority'] or '--'}] {r['status']:<13} {r['cve_id']:<18} {where}")
        print("Summary:", ", ".join(f"{k} {v}" for k, v in summary().items() if v))
    elif args.cmd == "open":
        r = open_item(args.cve_id.upper(), args.host, args.port)
        print(f"Opened {r['cve_id']} on {r['host']}:{r['port']} (status {r['status']}).")
    elif args.cmd == "status":
        try:
            r = set_status(args.cve_id.upper(), args.host, args.port, args.new_status,
                           note=args.note, assignee=args.assignee)
        except ValueError as e:
            raise SystemExit(f"error: {e}")
        print(f"{r['cve_id']} on {r['host']}:{r['port']} -> {r['status']}")
    elif args.cmd == "refs":
        for ref in advisory_refs(args.cve_id.upper()):
            url = ref["url"] or "(see vendor site)"
            print(f"  [{ref['kind']}] {ref['source']}: {url}")
            print(f"      {ref['detail']}")
    else:
        ap.print_help()


if __name__ == "__main__":
    main()
