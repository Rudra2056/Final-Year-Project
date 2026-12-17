"""Shared helpers for the extra intelligence sources (MITRE, GitHub, OSV, OpenCVE).

- http_get: one GET with timeouts and retries on network errors and 5xx answers.
- Enrichment bookkeeping for per-CVE sources: which CVEs to ask about, which were
  asked recently (source_lookup), and replacing a CVE's advisory rows.
"""

import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import requests

import config
import db


class SourceError(Exception):
    """A source could not be read (network failure, bad data, server error)."""


class RateLimited(SourceError):
    """The source asked us to slow down. `reset` is when it allows requests again."""

    def __init__(self, message, reset=None):
        super().__init__(message)
        self.reset = reset


class AuthError(SourceError):
    """The source rejected our credentials (or none were configured)."""


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def http_get(url, session=None, params=None, headers=None, allow_404=False):
    """GET a URL. Retries network errors and 5xx; returns the response.

    401/403 raise AuthError (403 with no rate-limit headers), 429 or an exhausted
    GitHub-style rate limit raise RateLimited, 404 returns the response only when
    allow_404 is set. Other 4xx raise SourceError straight away (retrying will not help).
    """
    session = session or requests.Session()
    last = None
    for attempt in range(1, config.SOURCE_MAX_RETRIES + 1):
        try:
            resp = session.get(url, params=params, headers=headers,
                               timeout=config.SOURCE_TIMEOUT_SECONDS)
        except requests.RequestException as exc:
            last = SourceError(f"network error: {exc}")
        else:
            code = resp.status_code
            if code == 200 or (code == 404 and allow_404):
                return resp
            remaining = resp.headers.get("X-RateLimit-Remaining")
            if code == 429 or (code == 403 and remaining == "0"):
                raise RateLimited(f"rate limited by {url.split('/')[2]}",
                                  reset=resp.headers.get("X-RateLimit-Reset"))
            if code in (401, 403):
                raise AuthError(f"HTTP {code}: credentials rejected or missing")
            if code < 500:
                raise SourceError(f"HTTP {code} from {url}")
            last = SourceError(f"HTTP {code} from {url}")
        if attempt < config.SOURCE_MAX_RETRIES:
            time.sleep(config.SOURCE_RETRY_DELAY_SECONDS)
    raise last


# ---------- run status (shown on the dashboard's Data sources page) ----------

def record_status(db_path, source, result, duration):
    """Save the outcome of one run of a source in source_status."""
    db.init_db(db_path)
    conn = db.get_connection(db_path)
    try:
        with conn:
            conn.execute(
                """INSERT INTO source_status (source, last_run, status, records, message, duration_s)
                   VALUES (?, ?, ?, ?, ?, ?)
                   ON CONFLICT(source) DO UPDATE SET last_run = excluded.last_run,
                       status = excluded.status, records = excluded.records,
                       message = excluded.message, duration_s = excluded.duration_s""",
                (source, now(), result["status"], int(result.get("records") or 0),
                 result.get("message"), round(duration, 1)))
    finally:
        conn.close()


@contextmanager
def tracked(source, db_path=None):
    """Record a source's run when it is started from its own command, so the
    Data sources page is right whichever way a source was run. Usage:

        with tracked("kev") as result:
            ...
            result.update(records=n, message="...")

    A failure is recorded as 'error' and then re-raised. Writing the status is
    best effort: it never turns a successful run into a failed one.
    """
    result = {"status": "ok", "records": 0, "message": ""}
    start = time.monotonic()
    try:
        yield result
    except BaseException as exc:
        if isinstance(exc, (KeyboardInterrupt, SystemExit)):
            result.update(status="error", message=f"stopped before finishing ({type(exc).__name__})")
        else:
            result.update(status="error", message=f"{type(exc).__name__}: {exc}")
        _safe_record(db_path, source, result, start)
        raise
    _safe_record(db_path, source, result, start)


def _safe_record(db_path, source, result, start):
    try:
        record_status(db_path, source, result, time.monotonic() - start)
    except Exception:
        pass


# ---------- enrichment bookkeeping ----------

def target_cves(db_path=None, top=None):
    """CVEs worth enriching: everything correlated to a scan, every KEV CVE and
    the top N by risk. Scan matches come first (they matter most to the lab)."""
    top = config.ENRICH_TOP_BY_RISK if top is None else top
    conn = db.get_connection(db_path)
    try:
        ordered, seen = [], set()
        queries = [
            ("SELECT DISTINCT c.cve_id FROM correlations c "
             "LEFT JOIN cve_analysis a USING (cve_id) ORDER BY a.risk_score DESC", ()),
            ("SELECT k.cve_id FROM kev k LEFT JOIN cve_analysis a USING (cve_id) "
             "ORDER BY a.risk_score DESC", ()),
            ("SELECT cve_id FROM cve_analysis ORDER BY risk_score DESC LIMIT ?", (top,)),
        ]
        for sql, args in queries:
            for (cve_id,) in conn.execute(sql, args):
                if cve_id not in seen:
                    seen.add(cve_id)
                    ordered.append(cve_id)
        return ordered
    finally:
        conn.close()


def due(conn, source, cve_ids, refresh_days=None):
    """The CVEs from cve_ids that `source` has not been asked about recently."""
    refresh_days = config.ENRICH_REFRESH_DAYS if refresh_days is None else refresh_days
    cutoff = (datetime.now(timezone.utc) - timedelta(days=refresh_days)).isoformat(timespec="seconds")
    recent = {r[0] for r in conn.execute(
        "SELECT cve_id FROM source_lookup WHERE source = ? AND checked_at >= ?", (source, cutoff))}
    return [c for c in cve_ids if c not in recent]


def mark_checked(conn, source, cve_id, found):
    conn.execute(
        """INSERT INTO source_lookup (source, cve_id, checked_at, found) VALUES (?, ?, ?, ?)
           ON CONFLICT(source, cve_id) DO UPDATE SET checked_at = excluded.checked_at,
                                                     found = excluded.found""",
        (source, cve_id, now(), 1 if found else 0))


def replace_advisories(conn, source, cve_id, rows):
    """Replace one source's advisory rows for one CVE. Returns rows stored."""
    conn.execute("DELETE FROM advisories WHERE source = ? AND cve_id = ?", (source, cve_id))
    stamp = now()
    for r in rows:
        conn.execute(
            """INSERT OR IGNORE INTO advisories
               (source, advisory_id, cve_id, ecosystem, package, vulnerable_range,
                fixed_version, severity, url, published, fetched_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (source, r["advisory_id"], cve_id, r.get("ecosystem") or "", r.get("package") or "",
             r.get("vulnerable_range") or "", r.get("fixed_version"), r.get("severity"),
             r.get("url"), r.get("published"), stamp))
    return len(rows)


def replace_cwe_links(conn, source, cve_id, cwe_ids):
    """Replace one source's CWE links for one CVE."""
    conn.execute("DELETE FROM cve_cwe WHERE cve_id = ? AND source = ?", (cve_id, source))
    conn.executemany("INSERT OR IGNORE INTO cve_cwe (cve_id, cwe_id, source) VALUES (?, ?, ?)",
                     [(cve_id, int(c), source) for c in cwe_ids])


def cwe_number(text):
    """'CWE-79' -> 79; anything else (NVD-CWE-Other, '', None) -> None."""
    text = (text or "").strip().upper()
    if text.startswith("CWE-") and text[4:].isdigit():
        return int(text[4:])
    return None
