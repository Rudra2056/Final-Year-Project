"""OpenCVE: CVE titles, affected vendors/products and change tracking.

Uses OpenCVE's API v2 (https://app.opencve.io/api/v2), written against its
published OpenAPI schema (GET /cves/{cve_id}, GET /cves/{cve_id}/changes).
OpenCVE requires an organisation API token, created in your OpenCVE organisation
settings and supplied through the environment:

    export OPENCVE_TOKEN="opc_org.<token_id>.<secret>"

Without a token this source is skipped (status "skipped"), never faked.

Stored per CVE: OpenCVE's title, vendors and products, the number of recorded
changes to the CVE and when OpenCVE last saw it change. OpenCVE's CWE list is
added to cve_cwe (source 'opencve').

Usage:
    python opencve_client.py CVE-2021-44228 [CVE-...]
"""

import sys
import time

import requests

import config
import db
from source_util import (tracked, AuthError, RateLimited, SourceError, cwe_number, due,
                         http_get, mark_checked, now, replace_cwe_links)

SOURCE = "opencve"


def _headers(token):
    return {"Authorization": f"Bearer {token}", "Accept": "application/json"}


def _cwes(weaknesses):
    """CWE numbers from OpenCVE's weaknesses field (a list of strings or objects)."""
    found = set()
    items = weaknesses.values() if isinstance(weaknesses, dict) else (weaknesses or [])
    for item in items:
        if isinstance(item, dict):
            item = item.get("cwe_id") or item.get("id") or item.get("name")
        n = cwe_number(str(item)) if item is not None else None
        if n is not None:
            found.add(n)
    return sorted(found)


def _vendors(vendors):
    """(vendors, products) from OpenCVE's vendors field. OpenCVE writes a product as
    'vendor$PRODUCT$product'; a dict {vendor: [products]} is also accepted."""
    vend, prods = set(), set()
    if isinstance(vendors, dict):
        for v, plist in vendors.items():
            vend.add(v)
            for p in plist or []:
                prods.add(f"{v}:{p}")
    else:
        for item in vendors or []:
            item = str(item)
            if "$PRODUCT$" in item:
                v, p = item.split("$PRODUCT$", 1)
                vend.add(v)
                prods.add(f"{v}:{p}")
            elif item:
                vend.add(item)
    return sorted(vend), sorted(prods)


def parse(detail, changes=None):
    if not isinstance(detail, dict) or not detail.get("cve_id"):
        raise SourceError("unexpected OpenCVE response")
    vendors, products = _vendors(detail.get("vendors"))
    return {"cve_id": detail["cve_id"], "title": detail.get("title"),
            "vendors": ",".join(vendors), "products": ",".join(products),
            "changes": changes, "updated_at": detail.get("updated_at"),
            "cwe_ids": _cwes(detail.get("weaknesses"))}


def fetch(cve_id, token, session=None):
    """OpenCVE's record for one CVE, or None if OpenCVE does not have it."""
    resp = http_get(f"{config.OPENCVE_API_URL}/cves/{cve_id}", session,
                    headers=_headers(token), allow_404=True)
    if resp.status_code == 404:
        return None
    try:
        detail = resp.json()
    except ValueError:
        raise SourceError("OpenCVE returned invalid JSON")
    changes = None
    cresp = http_get(f"{config.OPENCVE_API_URL}/cves/{cve_id}/changes", session,
                     params={"page_size": 1}, headers=_headers(token), allow_404=True)
    if cresp.status_code == 200:
        try:
            changes = cresp.json().get("count")
        except (ValueError, AttributeError):
            changes = None
    return parse(detail, changes)


def sync(cve_ids, db_path=None, session=None, limit=None, token=None, refresh_days=None, delay=None):
    """Enrich the given CVEs. Returns a result dict for the collector."""
    token = config.OPENCVE_TOKEN if token is None else token
    if not token:
        return {"status": "skipped", "records": 0,
                "message": "OPENCVE_TOKEN not set (create an organisation token at app.opencve.io)"}
    limit = config.ENRICH_MAX_PER_RUN["opencve"] if limit is None else limit
    delay = config.OPENCVE_DELAY_SECONDS if delay is None else delay
    session = session or requests.Session()     # one connection reused for every lookup
    db.init_db(db_path)
    conn = db.get_connection(db_path)
    stored = checked = 0
    status, message = "ok", ""
    try:
        pending = due(conn, SOURCE, cve_ids, refresh_days)
        todo = pending[:limit]
        for i, cve_id in enumerate(todo):
            try:
                rec = fetch(cve_id, token, session)
            except AuthError as exc:
                return {"status": "error", "records": stored,
                        "message": f"OpenCVE rejected the token: {exc}"}
            except RateLimited:
                status, message = "partial", f"OpenCVE rate limit after {checked} CVEs"
                break
            with conn:
                if rec:
                    conn.execute(
                        """INSERT INTO opencve (cve_id, title, vendors, products, changes, updated_at, fetched_at)
                           VALUES (?, ?, ?, ?, ?, ?, ?)
                           ON CONFLICT(cve_id) DO UPDATE SET title = excluded.title,
                               vendors = excluded.vendors, products = excluded.products,
                               changes = excluded.changes, updated_at = excluded.updated_at,
                               fetched_at = excluded.fetched_at""",
                        (cve_id, rec["title"], rec["vendors"], rec["products"], rec["changes"],
                         rec["updated_at"], now()))
                    replace_cwe_links(conn, SOURCE, cve_id, rec["cwe_ids"])
                    stored += 1
                mark_checked(conn, SOURCE, cve_id, bool(rec))
            checked += 1
            if delay and i < len(todo) - 1:
                time.sleep(delay)
        left = len(pending) - checked
    finally:
        conn.close()
    if not message:
        message = f"checked {checked} CVEs, {stored} OpenCVE records"
    if left:
        message += f"; {left} CVEs still to check"
        status = "partial"
    return {"status": status, "records": stored, "message": message}


if __name__ == "__main__":
    ids = [a.upper() for a in sys.argv[1:]]
    if not ids:
        sys.exit("usage: python opencve_client.py CVE-ID [CVE-ID ...]")
    with tracked("opencve") as status:
        status.update(sync(ids, refresh_days=0))
    print(status["message"])
