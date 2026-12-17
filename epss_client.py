"""Download the daily EPSS scores for every CVE and store them in the epss table.

Usage:
    python epss_client.py
"""

import csv
import gzip
import io
import time

import requests

import config
import db
from source_util import tracked


class EpssError(Exception):
    """Raised when the EPSS file cannot be downloaded or looks wrong."""


def download_epss(session=None):
    """Return the EPSS CSV as text, retrying on network/server errors."""
    session = session or requests.Session()
    last_problem = None
    for attempt in range(1, config.EPSS_MAX_RETRIES + 1):
        try:
            response = session.get(
                config.EPSS_CSV_URL,
                headers={"User-Agent": config.USER_AGENT},
                timeout=config.EPSS_TIMEOUT_SECONDS,
            )   # requests follows the redirect to today's dated file
        except requests.RequestException as exc:
            last_problem = f"network error: {exc}"
        else:
            if response.status_code == 200:
                try:
                    return gzip.decompress(response.content).decode("utf-8")
                except (OSError, UnicodeDecodeError) as exc:
                    raise EpssError(f"EPSS file is not valid gzip/UTF-8: {exc}")
            last_problem = f"HTTP {response.status_code}"
        if attempt < config.EPSS_MAX_RETRIES:
            time.sleep(config.EPSS_RETRY_DELAY_SECONDS * attempt)
    raise EpssError(f"EPSS download failed after {config.EPSS_MAX_RETRIES} tries ({last_problem})")


def parse_metadata(line):
    """Read '#model_version:v2026.06.15,score_date:2026-12-15T12:00:21Z' into a dict."""
    meta = {}
    for part in line.lstrip("#").strip().split(","):
        key, sep, value = part.partition(":")
        if sep:
            meta[key.strip()] = value.strip()
    return meta


def parse_csv(text):
    """Turn the EPSS CSV text into (metadata, rows)."""
    lines = text.splitlines()
    meta = {}
    if lines and lines[0].startswith("#"):
        meta = parse_metadata(lines[0])
        lines = lines[1:]

    reader = csv.DictReader(lines)
    if reader.fieldnames != ["cve", "epss", "percentile"]:
        raise EpssError(f"unexpected EPSS columns: {reader.fieldnames}")

    rows = []
    for record in reader:
        try:
            rows.append({
                "cve_id": record["cve"].strip(),
                "epss": float(record["epss"]),
                "percentile": float(record["percentile"]),
                "score_date": meta.get("score_date"),
                "model_version": meta.get("model_version"),
            })
        except (TypeError, ValueError):
            continue   # skip a broken line instead of failing the whole import
    return meta, rows


def save_epss(conn, rows):
    """Replace the epss table with rows, all in one transaction."""
    with conn:
        conn.execute("DELETE FROM epss")
        conn.executemany(
            """INSERT INTO epss (cve_id, epss, percentile, score_date, model_version)
               VALUES (:cve_id, :epss, :percentile, :score_date, :model_version)
               ON CONFLICT(cve_id) DO NOTHING""",
            rows,
        )


def sync(db_path=None, session=None):
    """Download EPSS and store it. Returns (metadata, number_of_rows)."""
    meta, rows = parse_csv(download_epss(session))
    if not rows:
        raise EpssError("EPSS file has no scores; table left unchanged")

    db.init_db(db_path)
    conn = db.get_connection(db_path)
    try:
        save_epss(conn, rows)
        stored = conn.execute("SELECT COUNT(*) FROM epss").fetchone()[0]
    finally:
        conn.close()
    return meta, stored


def main():
    print("Downloading EPSS scores...")
    with tracked("epss") as result:
        meta, count = sync()
        result.update(records=count, message=f"scores for {str(meta.get('score_date', '?'))[:10]}: {count} CVEs")
    print(f"Saved {count} EPSS scores (score date {meta.get('score_date')}, "
          f"model {meta.get('model_version')}) to {config.DB_PATH}")


if __name__ == "__main__":
    main()
