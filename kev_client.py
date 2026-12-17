"""Download the CISA KEV catalog and store it in the kev table.

Usage:
    python kev_client.py
"""

import time

import requests

import config
import db
from source_util import tracked


class KevError(Exception):
    """Raised when the KEV feed cannot be downloaded or looks wrong."""


def download_kev(session=None):
    """Return the KEV feed as a dict, retrying on network/server errors."""
    session = session or requests.Session()
    last_problem = None
    for attempt in range(1, config.KEV_MAX_RETRIES + 1):
        try:
            response = session.get(
                config.KEV_URL,
                headers={"User-Agent": config.USER_AGENT},
                timeout=config.KEV_TIMEOUT_SECONDS,
            )
        except requests.RequestException as exc:
            last_problem = f"network error: {exc}"
        else:
            if response.status_code == 200:
                return response.json()
            last_problem = f"HTTP {response.status_code}"
        if attempt < config.KEV_MAX_RETRIES:
            time.sleep(config.KEV_RETRY_DELAY_SECONDS * attempt)
    raise KevError(f"KEV download failed after {config.KEV_MAX_RETRIES} tries ({last_problem})")


def parse_entry(item):
    """Turn one KEV entry into a row for the kev table."""
    return {
        "cve_id": item["cveID"].strip(),
        "vendor": item.get("vendorProject"),
        "product": item.get("product"),
        "vulnerability_name": item.get("vulnerabilityName"),
        "date_added": item["dateAdded"],
        "due_date": item.get("dueDate"),
        "ransomware_use": 1 if item.get("knownRansomwareCampaignUse") == "Known" else 0,
        "short_description": item.get("shortDescription"),
        "required_action": item.get("requiredAction"),
        "notes": item.get("notes"),
        "cwes": ",".join(item.get("cwes") or []),
    }


def save_kev(conn, rows):
    """Replace the kev table with rows, all in one transaction."""
    with conn:   # commits if everything works, rolls back on any error
        conn.execute("DELETE FROM kev")
        conn.executemany(
            """INSERT INTO kev (cve_id, vendor, product, vulnerability_name, date_added,
                                due_date, ransomware_use, short_description,
                                required_action, notes, cwes)
               VALUES (:cve_id, :vendor, :product, :vulnerability_name, :date_added,
                       :due_date, :ransomware_use, :short_description,
                       :required_action, :notes, :cwes)
               ON CONFLICT(cve_id) DO NOTHING""",   # feed duplicates: keep the first
            rows,
        )
    return len(rows)


def sync(db_path=None, session=None):
    """Download KEV and store it. Returns (catalog_version, number_of_entries)."""
    feed = download_kev(session)
    items = feed.get("vulnerabilities")
    if not items:
        # Never wipe the table because of an empty or broken download.
        raise KevError("KEV feed has no vulnerabilities; table left unchanged")

    rows = [parse_entry(item) for item in items]
    db.init_db(db_path)
    conn = db.get_connection(db_path)
    try:
        save_kev(conn, rows)
        stored = conn.execute("SELECT COUNT(*) FROM kev").fetchone()[0]
    finally:
        conn.close()
    return feed.get("catalogVersion"), stored


def main():
    print("Downloading CISA KEV catalog...")
    with tracked("kev") as result:
        version, count = sync()
        result.update(records=count, message=f"catalogue {version}: {count} entries")
    print(f"Saved {count} KEV entries (catalog version {version}) to {config.DB_PATH}")


if __name__ == "__main__":
    main()
