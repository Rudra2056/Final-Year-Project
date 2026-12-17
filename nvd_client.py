"""Fetch CVEs from the NVD CVE API 2.0 and save them into the cves table.

Usage:
    python nvd_client.py --days 7                       # CVEs published in the last 7 days
    python nvd_client.py --start 2024-01-01 --end 2024-06-30
    python nvd_client.py --days 3 --modified            # CVEs changed in the last 3 days
    python nvd_client.py --cve CVE-2021-44228 CVE-2017-0144
    python nvd_client.py --kev-missing --limit 50       # KEV CVEs not in cves yet
"""

import argparse
import re
import time
from datetime import datetime, timedelta, timezone

import requests

import config
import db
from source_util import tracked

NVD_DATE_FORMAT = "%Y-%m-%dT%H:%M:%S.000"

# Status codes worth retrying: NVD uses 403/429 for rate limiting, 5xx for server trouble.
RETRY_STATUSES = {403, 429, 500, 502, 503, 504}

# Which CVSS versions to use for the score, best first.
CVSS_PREFERENCE = ["cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"]


CVE_ID_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")

# How many fetched CVEs to save at once when fetching by ID.
ID_SAVE_BATCH = 50


class NvdError(Exception):
    """Raised when NVD cannot be reached or keeps failing."""


def build_windows(start, end, max_days=config.NVD_MAX_WINDOW_DAYS):
    """Split start..end into (window_start, window_end) pairs of at most max_days."""
    windows = []
    current = start
    while current < end:
        window_end = min(current + timedelta(days=max_days), end)
        windows.append((current, window_end))
        current = window_end
    return windows


def fetch_page(session, params):
    """GET one page from NVD, retrying on rate limits, server errors and timeouts."""
    headers = {"User-Agent": config.USER_AGENT}
    if config.NVD_API_KEY:
        headers["apiKey"] = config.NVD_API_KEY

    last_problem = None
    for attempt in range(1, config.NVD_MAX_RETRIES + 1):
        try:
            response = session.get(
                config.NVD_API_URL,
                params=params,
                headers=headers,
                timeout=config.NVD_TIMEOUT_SECONDS,
            )
        except requests.RequestException as exc:
            last_problem = f"network error: {exc}"
        else:
            if response.status_code == 200:
                return response.json()
            if response.status_code not in RETRY_STATUSES:
                raise NvdError(f"NVD returned HTTP {response.status_code}: {response.text[:200]}")
            last_problem = f"HTTP {response.status_code}"

        if attempt < config.NVD_MAX_RETRIES:
            time.sleep(config.NVD_DELAY_SECONDS * attempt)   # wait longer each try

    raise NvdError(f"NVD failed after {config.NVD_MAX_RETRIES} tries ({last_problem})")


def fetch_cves(start, end, by_modified=False, session=None):
    """Yield raw NVD vulnerability dicts for every CVE in start..end."""
    session = session or requests.Session()
    start_key, end_key = (
        ("lastModStartDate", "lastModEndDate") if by_modified
        else ("pubStartDate", "pubEndDate")
    )
    first_request = True

    for window_start, window_end in build_windows(start, end):
        start_index = 0
        while True:
            if not first_request:
                time.sleep(config.NVD_DELAY_SECONDS)   # respect NVD rate limit
            first_request = False

            data = fetch_page(session, {
                start_key: window_start.strftime(NVD_DATE_FORMAT),
                end_key: window_end.strftime(NVD_DATE_FORMAT),
                "resultsPerPage": config.NVD_PAGE_SIZE,
                "startIndex": start_index,
            })
            vulns = data.get("vulnerabilities", [])
            yield from vulns

            start_index += len(vulns)
            if not vulns or start_index >= data.get("totalResults", 0):
                break


def parse_cve(vuln):
    """Turn one NVD vulnerability dict into a row for the cves table."""
    cve = vuln["cve"]

    description = None
    for desc in cve.get("descriptions", []):
        if desc.get("lang") == "en":
            description = desc.get("value")
            break

    score = severity = vector = None
    metrics = cve.get("metrics", {})
    for key in CVSS_PREFERENCE:
        entries = metrics.get(key)
        if not entries:
            continue
        # Prefer NVD's own ("Primary") score over a vendor's.
        metric = next((m for m in entries if m.get("type") == "Primary"), entries[0])
        data = metric.get("cvssData", {})
        score = data.get("baseScore")
        severity = data.get("baseSeverity") or metric.get("baseSeverity")  # v2 keeps it outside
        vector = data.get("vectorString")
        break

    return {
        "cve_id": cve["id"],
        "published": cve["published"],
        "last_modified": cve["lastModified"],
        "description": description,
        "cvss_score": score,
        "cvss_severity": severity,
        "cvss_vector": vector,
        "cwe_ids": parse_cwes(cve),
    }


def parse_cwes(cve):
    """CWE numbers NVD lists for a CVE, e.g. [79, 89]. Placeholders such as
    NVD-CWE-Other or NVD-CWE-noinfo are not real CWEs and are skipped."""
    found = set()
    for weakness in cve.get("weaknesses", []):
        for desc in weakness.get("description", []):
            value = (desc.get("value") or "").strip()
            if value.startswith("CWE-") and value[4:].isdigit():
                found.add(int(value[4:]))
    return sorted(found)


def save_cves(conn, rows):
    """Insert rows; if a CVE already exists, update it. Returns how many were saved."""
    sql = """
        INSERT INTO cves (cve_id, published, last_modified, description,
                          cvss_score, cvss_severity, cvss_vector)
        VALUES (:cve_id, :published, :last_modified, :description,
                :cvss_score, :cvss_severity, :cvss_vector)
        ON CONFLICT(cve_id) DO UPDATE SET
            published     = excluded.published,
            last_modified = excluded.last_modified,
            description   = excluded.description,
            cvss_score    = excluded.cvss_score,
            cvss_severity = excluded.cvss_severity,
            cvss_vector   = excluded.cvss_vector
    """
    conn.executemany(sql, rows)
    # Keep NVD's CWE links in step with the latest copy of each CVE.
    for row in rows:
        if "cwe_ids" not in row:
            continue
        conn.execute("DELETE FROM cve_cwe WHERE cve_id = ? AND source = 'nvd'", (row["cve_id"],))
        conn.executemany(
            "INSERT OR IGNORE INTO cve_cwe (cve_id, cwe_id, source) VALUES (?, ?, 'nvd')",
            [(row["cve_id"], cwe) for cwe in row["cwe_ids"]])
    conn.commit()
    return len(rows)


def sync(start, end, by_modified=False, db_path=None, session=None):
    """Fetch CVEs from NVD and save them. Returns the number saved."""
    db.init_db(db_path)
    conn = db.get_connection(db_path)
    total = 0
    batch = []
    try:
        for vuln in fetch_cves(start, end, by_modified, session):
            batch.append(parse_cve(vuln))
            if len(batch) >= config.NVD_PAGE_SIZE:
                total += save_cves(conn, batch)
                batch = []
        if batch:
            total += save_cves(conn, batch)
    finally:
        conn.close()
    return total


def fetch_cves_by_cpe(cpe23, session=None):
    """Yield NVD records for every CVE whose affected-product list matches cpe23.

    Uses NVD's virtualMatchString, so version ranges in NVD are honoured
    (e.g. "all versions before 2.2.15" matches 2.2.8).
    """
    session = session or requests.Session()
    start_index = 0
    while True:
        if start_index > 0:
            time.sleep(config.NVD_DELAY_SECONDS)
        data = fetch_page(session, {
            "virtualMatchString": cpe23,
            "resultsPerPage": config.NVD_PAGE_SIZE,
            "startIndex": start_index,
        })
        vulns = data.get("vulnerabilities", [])
        yield from vulns
        start_index += len(vulns)
        if not vulns or start_index >= data.get("totalResults", 0):
            break


def is_valid_cve_id(cve_id):
    """True for IDs like CVE-2021-44228."""
    return bool(CVE_ID_PATTERN.match(cve_id))


def missing_kev_ids(conn):
    """CVE IDs that are in kev but not yet in cves, newest KEV additions first."""
    rows = conn.execute(
        """SELECT kev.cve_id FROM kev
           LEFT JOIN cves ON cves.cve_id = kev.cve_id
           WHERE cves.cve_id IS NULL
           ORDER BY kev.date_added DESC"""
    ).fetchall()
    return [row["cve_id"] for row in rows]


def fetch_cves_by_ids(cve_ids, session=None, failed=None):
    """Yield the NVD record for each CVE ID, one request per ID.

    IDs that NVD does not know, or that keep failing, are skipped and
    added to the `failed` list if one is given.
    """
    session = session or requests.Session()
    for i, cve_id in enumerate(cve_ids):
        if i > 0:
            time.sleep(config.NVD_DELAY_SECONDS)   # respect NVD rate limit
        try:
            data = fetch_page(session, {"cveId": cve_id})
        except NvdError:
            if failed is not None:
                failed.append(cve_id)
            continue
        vulns = data.get("vulnerabilities", [])
        if not vulns and failed is not None:
            failed.append(cve_id)              # NVD has no record for it
        yield from vulns


def sync_ids(cve_ids, db_path=None, session=None, progress=None):
    """Fetch the given CVE IDs from NVD and save them.

    Saves every ID_SAVE_BATCH CVEs, so stopping with Ctrl+C keeps what was done.
    Returns (number_saved, list_of_failed_ids).
    """
    db.init_db(db_path)
    conn = db.get_connection(db_path)
    failed = []
    saved = 0
    batch = []
    try:
        for vuln in fetch_cves_by_ids(cve_ids, session, failed):
            batch.append(parse_cve(vuln))
            if len(batch) >= ID_SAVE_BATCH:
                saved += save_cves(conn, batch)
                batch = []
                if progress:
                    progress(saved + len(failed), len(cve_ids))
        if batch:
            saved += save_cves(conn, batch)
    finally:
        conn.close()
    return saved, failed


def parse_args():
    parser = argparse.ArgumentParser(description="Fetch CVEs from NVD into the local database.")
    parser.add_argument("--days", type=int, help="fetch the last N days")
    parser.add_argument("--start", help="start date, YYYY-MM-DD")
    parser.add_argument("--end", help="end date, YYYY-MM-DD (default: now)")
    parser.add_argument("--modified", action="store_true",
                        help="filter by last-modified date instead of published date")
    parser.add_argument("--cve", nargs="+", metavar="CVE_ID", help="fetch these CVE IDs")
    parser.add_argument("--kev-missing", action="store_true",
                        help="fetch KEV CVEs that are not in the cves table yet")
    parser.add_argument("--limit", type=int, help="with --kev-missing: fetch at most N")
    args = parser.parse_args()

    modes = [bool(args.days or args.start), bool(args.cve), args.kev_missing]
    if sum(modes) != 1:
        parser.error("give exactly one of: --days/--start, --cve, --kev-missing")
    if args.cve:
        bad = [c for c in args.cve if not is_valid_cve_id(c)]
        if bad:
            parser.error(f"not valid CVE IDs: {', '.join(bad)}")
    return args


def print_rate_info():
    print(f"(API key {'set' if config.NVD_API_KEY else 'not set'}, "
          f"{config.NVD_DELAY_SECONDS}s between requests)")


def run_ids(cve_ids):
    seconds = len(cve_ids) * config.NVD_DELAY_SECONDS
    eta = f"{seconds / 60:.0f} min" if seconds >= 60 else f"{seconds:.0f} s"
    print(f"Fetching {len(cve_ids)} CVEs by ID, about {eta} ", end="")
    print_rate_info()
    with tracked("nvd") as result:
        saved, failed = sync_ids(
            cve_ids,
            progress=lambda done, total: print(f"  {done}/{total} done"),
        )
        result.update(status="partial" if failed else "ok", records=saved,
                      message=f"{saved} CVEs fetched by ID" + (f", {len(failed)} not found or failed" if failed else ""))
    print(f"Saved {saved} CVEs to {config.DB_PATH}")
    if failed:
        print(f"{len(failed)} not found or failed: {', '.join(failed[:10])}"
              f"{' ...' if len(failed) > 10 else ''}")


def main():
    args = parse_args()

    if args.cve:
        run_ids(args.cve)
        return

    if args.kev_missing:
        db.init_db()
        conn = db.get_connection()
        try:
            ids = missing_kev_ids(conn)
        finally:
            conn.close()
        if args.limit:
            ids = ids[:args.limit]
        if not ids:
            print("Every KEV CVE is already in the cves table (or KEV is empty: run kev_client.py).")
            return
        run_ids(ids)
        return

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    end = datetime.strptime(args.end, "%Y-%m-%d") if args.end else now
    start = end - timedelta(days=args.days) if args.days else datetime.strptime(args.start, "%Y-%m-%d")
    mode = "modified" if args.modified else "published"
    print(f"Fetching CVEs {mode} {start:%Y-%m-%d} to {end:%Y-%m-%d} ", end="")
    print_rate_info()
    with tracked("nvd") as result:
        count = sync(start, end, by_modified=args.modified)
        result.update(records=count, message=f"{count} CVEs {mode} {start:%Y-%m-%d} to {end:%Y-%m-%d}")
    print(f"Saved {count} CVEs to {config.DB_PATH}")


if __name__ == "__main__":
    main()
