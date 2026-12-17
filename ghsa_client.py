"""GitHub Security Advisories: which packages a CVE affects and the first fixed version.

For each CVE, asks GitHub's public advisory API (https://api.github.com/advisories)
and stores one row per affected package: ecosystem (pip, npm, maven ...), package
name, vulnerable version range and GitHub's "first patched version". These are
published by GitHub's reviewed advisory database, so remediation can quote a real
fixed version instead of guessing one. Withdrawn advisories are skipped.

A token is optional (env GITHUB_TOKEN). Without one GitHub allows 60 requests an
hour; the client stops cleanly when the limit runs out and the next run resumes.

Usage:
    python ghsa_client.py CVE-2021-44228 [CVE-...]
"""

import sys
import time

import requests

import config
import db
from source_util import (tracked, RateLimited, SourceError, cwe_number, due, http_get,
                         mark_checked, replace_advisories, replace_cwe_links)

SOURCE = "ghsa"


def _headers(token=None):
    token = config.GITHUB_TOKEN if token is None else token
    h = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


def parse(advisories):
    """Turn GitHub's advisory list into (rows, cwe_ids)."""
    rows, cwes = [], set()
    for adv in advisories or []:
        if adv.get("withdrawn_at"):
            continue
        base = {"advisory_id": adv.get("ghsa_id"), "severity": adv.get("severity"),
                "url": adv.get("html_url"), "published": adv.get("published_at")}
        if not base["advisory_id"]:
            continue
        for c in adv.get("cwes") or []:
            n = cwe_number(c.get("cwe_id"))
            if n is not None:
                cwes.add(n)
        vulns = adv.get("vulnerabilities") or []
        if not vulns:
            rows.append(dict(base))
        for v in vulns:
            pkg = v.get("package") or {}
            rows.append(dict(base, ecosystem=pkg.get("ecosystem"), package=pkg.get("name"),
                             vulnerable_range=v.get("vulnerable_version_range"),
                             fixed_version=v.get("first_patched_version")))
    return rows, sorted(cwes)


def fetch(cve_id, session=None, token=None):
    """Advisories for one CVE. Raises RateLimited when the hourly allowance is used up."""
    resp = http_get(config.GITHUB_API_URL, session,
                    params={"cve_id": cve_id, "per_page": 100}, headers=_headers(token))
    try:
        data = resp.json()
    except ValueError:
        raise SourceError("GitHub returned invalid JSON")
    if not isinstance(data, list):
        raise SourceError("unexpected GitHub response")
    remaining = resp.headers.get("X-RateLimit-Remaining")
    return parse(data), (int(remaining) if remaining and remaining.isdigit() else None)


def sync(cve_ids, db_path=None, session=None, limit=None, token=None, refresh_days=None):
    """Enrich the given CVEs. Returns a result dict for the collector."""
    token = config.GITHUB_TOKEN if token is None else token
    if limit is None:
        limit = config.ENRICH_MAX_PER_RUN["ghsa_token" if token else "ghsa"]
    session = session or requests.Session()     # one connection reused for every lookup
    db.init_db(db_path)
    conn = db.get_connection(db_path)
    stored = checked = 0
    status, message = "ok", ""
    try:
        pending = due(conn, SOURCE, cve_ids, refresh_days)
        todo = pending[:limit]
        for cve_id in todo:
            try:
                (rows, cwes), remaining = fetch(cve_id, session, token)
            except RateLimited as exc:
                status = "partial"
                message = f"GitHub rate limit reached after {checked} CVEs; resumes next run"
                if exc.reset:
                    message += f" (resets at {time.strftime('%H:%M UTC', time.gmtime(int(exc.reset)))})"
                break
            with conn:
                stored += replace_advisories(conn, SOURCE, cve_id, rows)
                if cwes:
                    replace_cwe_links(conn, SOURCE, cve_id, cwes)
                mark_checked(conn, SOURCE, cve_id, bool(rows))
            checked += 1
            if remaining is not None and remaining <= 1:
                status = "partial"
                message = f"GitHub rate limit nearly used after {checked} CVEs; resumes next run"
                break
        left = len(pending) - checked
    finally:
        conn.close()
    if not message:
        message = f"checked {checked} CVEs, {stored} package advisories"
    if left:
        message += f"; {left} CVEs still to check" + ("" if token else " (set GITHUB_TOKEN for 5,000/hour)")
        if status == "ok":
            status = "partial"
    return {"status": status, "records": stored, "message": message}


if __name__ == "__main__":
    ids = [a.upper() for a in sys.argv[1:]]
    if not ids:
        sys.exit("usage: python ghsa_client.py CVE-ID [CVE-ID ...]")
    with tracked("ghsa") as status:
        status.update(sync(ids, refresh_days=0))
    print(status["message"])
