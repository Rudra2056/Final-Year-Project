"""OSV.dev: open-source vulnerability records with affected versions and fixes.

For each CVE, reads https://api.osv.dev/v1/vulns/<CVE-ID> and stores the fix
information it carries:
  - packages in an ecosystem (PyPI, npm, Go, Debian ...) with the version that fixes them
  - products identified by CPE (e.g. apache:http_server) with the fixed version OSV
    extracted from NVD's version ranges ("unresolved_ranges" in OSV's data)
  - upstream git repositories with the fixing commit

OSV needs no key. A CVE that OSV does not know returns 404 and is recorded as
"checked, nothing found" so it is not asked again until the refresh period ends.

Usage:
    python osv_client.py CVE-2021-44228 [CVE-...]
"""

import sys
import time

import requests

import config
import db
from source_util import (tracked, RateLimited, SourceError, due, http_get, mark_checked,
                         replace_advisories)

SOURCE = "osv"


def _range_text(events):
    """OSV events -> a readable range such as '>= 2.0, < 2.15.0' plus the fixed version."""
    parts, fixed = [], None
    for ev in events or []:
        if "introduced" in ev and ev["introduced"] not in ("0", None):
            parts.append(f">= {ev['introduced']}")
        if "fixed" in ev:
            fixed = ev["fixed"]
            parts.append(f"< {ev['fixed']}")
        if "last_affected" in ev:
            parts.append(f"<= {ev['last_affected']}")
    return ", ".join(parts), fixed


def parse(record):
    """Rows of fix information from one OSV record."""
    if not isinstance(record, dict) or not record.get("id"):
        raise SourceError("unexpected OSV record")
    osv_id = record["id"]
    url = f"https://osv.dev/vulnerability/{osv_id}"
    base = {"advisory_id": osv_id, "url": url, "published": record.get("published")}
    rows = []

    for aff in record.get("affected") or []:
        pkg = aff.get("package") or {}
        for rng in aff.get("ranges") or []:
            text, fixed = _range_text(rng.get("events"))
            if pkg.get("name"):
                rows.append(dict(base, ecosystem=pkg.get("ecosystem"), package=pkg["name"],
                                 vulnerable_range=text, fixed_version=fixed))
            elif rng.get("type") == "GIT" and rng.get("repo") and fixed:
                rows.append(dict(base, ecosystem="GIT", package=rng["repo"],
                                 vulnerable_range="", fixed_version=fixed[:12]))

    for unresolved in (record.get("database_specific") or {}).get("unresolved_ranges") or []:
        product = unresolved.get("vendor_product")
        for extracted in unresolved.get("extracted_events") or []:
            text, fixed = _range_text(extracted.get("range"))
            if product and text:
                rows.append(dict(base, ecosystem="CPE", package=product,
                                 vulnerable_range=text, fixed_version=fixed))
    return rows


def fetch(cve_id, session=None):
    """Fix rows for one CVE, or [] if OSV has no record for it."""
    resp = http_get(f"{config.OSV_API_URL}/{cve_id}", session, allow_404=True)
    if resp.status_code == 404:
        return []
    try:
        return parse(resp.json())
    except ValueError:
        raise SourceError("OSV returned invalid JSON")


def sync(cve_ids, db_path=None, session=None, limit=None, refresh_days=None, delay=None):
    """Enrich the given CVEs. Returns a result dict for the collector."""
    limit = config.ENRICH_MAX_PER_RUN["osv"] if limit is None else limit
    delay = config.OSV_DELAY_SECONDS if delay is None else delay
    session = session or requests.Session()     # one connection reused for every lookup
    db.init_db(db_path)
    conn = db.get_connection(db_path)
    stored = checked = found = 0
    status, message = "ok", ""
    try:
        pending = due(conn, SOURCE, cve_ids, refresh_days)
        todo = pending[:limit]
        for i, cve_id in enumerate(todo):
            try:
                rows = fetch(cve_id, session)
            except RateLimited:
                status, message = "partial", f"OSV asked us to slow down after {checked} CVEs"
                break
            with conn:
                stored += replace_advisories(conn, SOURCE, cve_id, rows)
                mark_checked(conn, SOURCE, cve_id, bool(rows))
            checked += 1
            found += bool(rows)
            if delay and i < len(todo) - 1:
                time.sleep(delay)
        left = len(pending) - checked
    finally:
        conn.close()
    if not message:
        message = f"checked {checked} CVEs, {found} known to OSV, {stored} fix records"
    if left:
        message += f"; {left} CVEs still to check"
        status = "partial"
    return {"status": status, "records": stored, "message": message}


if __name__ == "__main__":
    ids = [a.upper() for a in sys.argv[1:]]
    if not ids:
        sys.exit("usage: python osv_client.py CVE-ID [CVE-ID ...]")
    with tracked("osv") as status:
        status.update(sync(ids, refresh_days=0))
    print(status["message"])
