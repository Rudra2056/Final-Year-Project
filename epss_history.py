"""Historical EPSS monitoring (Feature 2).

EPSS gives, for each CVE, the probability (0-1) of exploitation ACTIVITY in the
next 30 days. It does NOT confirm that any particular asset is vulnerable.

The daily collector (epss_client.py) keeps only the latest score per CVE. This
module keeps a *history* so we can see which CVEs are trending up:

  * snapshot_current() copies today's epss rows into epss_history, keeping the
    past (INSERT OR IGNORE on the (cve_id, score_date) unique key -> no
    duplicates, no overwrites).
  * fetch_api_history() pulls a real time-series for a CVE from the FIRST EPSS
    API when network is available, handling failures and rate limits.
  * trend() / rising() compute changes over 7/14/30 days from stored history
    only, never inventing values when history is missing.

Writes only to epss_history; never changes the live epss table.
"""

import argparse
from datetime import date, datetime, timezone

import requests

import config
import db


class EpssApiError(Exception):
    """Raised when the FIRST EPSS API cannot be reached or returns bad data."""


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def snapshot_current(db_path=None, score_date=None):
    """Copy the current epss table into epss_history. Returns rows added.

    score_date defaults to each row's own score_date (the date EPSS produced it),
    falling back to today. Existing (cve_id, score_date) rows are left untouched.
    """
    db.init_db(db_path)
    conn = db.get_connection(db_path)
    today = date.today().isoformat()
    try:
        rows = conn.execute(
            "SELECT cve_id, epss, percentile, score_date, model_version FROM epss").fetchall()
        before = conn.execute("SELECT COUNT(*) FROM epss_history").fetchone()[0]
        with conn:
            for r in rows:
                sd = score_date or (r["score_date"][:10] if r["score_date"] else today)
                conn.execute(
                    """INSERT OR IGNORE INTO epss_history
                       (cve_id, score_date, epss, percentile, model_version, recorded_at)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    (r["cve_id"], sd, r["epss"], r["percentile"], r["model_version"], _now()))
        after = conn.execute("SELECT COUNT(*) FROM epss_history").fetchone()[0]
    finally:
        conn.close()
    return after - before


def record(cve_id, score_date, epss, percentile=None, model_version=None, db_path=None):
    """Store one historical point. Returns True if inserted, False if it already existed."""
    conn = db.get_connection(db_path)
    try:
        with conn:
            cur = conn.execute(
                """INSERT OR IGNORE INTO epss_history
                   (cve_id, score_date, epss, percentile, model_version, recorded_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (cve_id, score_date[:10], float(epss), percentile, model_version, _now()))
        return cur.rowcount == 1
    finally:
        conn.close()


def history(cve_id, db_path=None):
    """All stored points for a CVE, oldest first: [{score_date, epss, percentile}]."""
    conn = db.get_connection(db_path)
    try:
        rows = conn.execute(
            """SELECT score_date, epss, percentile FROM epss_history
               WHERE cve_id = ? ORDER BY score_date""", (cve_id,)).fetchall()
    finally:
        conn.close()
    return [dict(r) for r in rows]


def fetch_api_history(cve_id, session=None):
    """Return the EPSS time-series for one CVE from the FIRST API as
    [{score_date, epss, percentile}], oldest first. Raises EpssApiError on
    failure; the caller decides whether to continue.
    """
    session = session or requests.Session()
    last = None
    for attempt in range(1, config.EPSS_API_MAX_RETRIES + 1):
        try:
            resp = session.get(
                config.EPSS_API_URL,
                params={"cve": cve_id, "scope": "time-series"},
                headers={"User-Agent": config.USER_AGENT},
                timeout=config.EPSS_API_TIMEOUT_SECONDS)
        except requests.RequestException as exc:
            last = f"network error: {exc}"
        else:
            if resp.status_code == 429:
                last = "rate limited (HTTP 429)"
            elif resp.status_code != 200:
                last = f"HTTP {resp.status_code}"
            else:
                try:
                    payload = resp.json()
                except ValueError as exc:
                    raise EpssApiError(f"EPSS API returned invalid JSON: {exc}")
                return _parse_api(payload, cve_id)
        if attempt < config.EPSS_API_MAX_RETRIES:
            import time
            time.sleep(config.EPSS_API_RETRY_DELAY_SECONDS * attempt)
    raise EpssApiError(f"EPSS API failed for {cve_id} after "
                       f"{config.EPSS_API_MAX_RETRIES} tries ({last})")


def _parse_api(payload, cve_id):
    """Turn a FIRST EPSS time-series JSON body into sorted history points."""
    data = payload.get("data")
    if not isinstance(data, list):
        raise EpssApiError("EPSS API response had no 'data' list")
    series = []
    for entry in data:
        ts = entry.get("time-series") or []
        for point in ts:
            try:
                series.append({"score_date": point["date"][:10],
                               "epss": float(point["epss"]),
                               "percentile": float(point.get("percentile") or 0)})
            except (KeyError, TypeError, ValueError):
                continue   # skip a malformed point rather than fail the whole series
        # Some responses put the current score at the top level too.
        if entry.get("epss") and entry.get("date"):
            try:
                series.append({"score_date": entry["date"][:10],
                               "epss": float(entry["epss"]),
                               "percentile": float(entry.get("percentile") or 0)})
            except (TypeError, ValueError):
                pass
    # De-duplicate by date, keep sorted oldest first.
    by_date = {p["score_date"]: p for p in series}
    return [by_date[d] for d in sorted(by_date)]


def backfill_api(cve_ids, db_path=None, session=None, log=print):
    """Fetch and store history for several CVEs. Skips (does not fail) on API
    errors for an individual CVE. Returns {cve_id: points_added}."""
    session = session or requests.Session()
    added = {}
    for cve_id in cve_ids:
        try:
            points = fetch_api_history(cve_id, session=session)
        except EpssApiError as exc:
            log(f"[epss_history] {cve_id}: {exc}")
            added[cve_id] = 0
            continue
        n = 0
        for p in points:
            if record(cve_id, p["score_date"], p["epss"], p["percentile"], db_path=db_path):
                n += 1
        added[cve_id] = n
        log(f"[epss_history] {cve_id}: stored {n} new points")
    return added


def _direction(change):
    """increasing / decreasing / stable, from a probability change (0-1)."""
    if change is None:
        return "unknown"
    if abs(change) < config.EPSS_STABLE_BAND:
        return "stable"
    return "increasing" if change > 0 else "decreasing"


def trend(cve_id, db_path=None, windows=None):
    """Score changes over each window for one CVE, from stored history only.

    Returns {current, current_date, windows: {W: {previous, previous_date,
    change, change_pp, direction, significant}}} or None if there is no history.
    A window with too little history is present but with change=None (not 0).
    """
    windows = windows or config.EPSS_TREND_WINDOWS
    pts = history(cve_id, db_path)
    if not pts:
        return None
    latest = pts[-1]
    latest_date = date.fromisoformat(latest["score_date"])
    out = {"cve_id": cve_id, "current": latest["epss"],
           "current_date": latest["score_date"], "points": len(pts), "windows": {}}
    for w in windows:
        target = latest_date.fromordinal(latest_date.toordinal() - w)
        prior = None
        for p in pts[:-1]:
            if date.fromisoformat(p["score_date"]) <= target:
                prior = p   # keep the newest point at/below the target date
        if prior is None:
            out["windows"][w] = {"previous": None, "previous_date": None,
                                 "change": None, "change_pp": None,
                                 "direction": "unknown", "significant": False}
        else:
            change = round(latest["epss"] - prior["epss"], 6)
            out["windows"][w] = {
                "previous": prior["epss"], "previous_date": prior["score_date"],
                "change": change, "change_pp": round(change * 100, 2),
                "direction": _direction(change),
                "significant": abs(change) >= config.EPSS_ALERT_DELTA}
    return out


def rising(db_path=None, window=30, min_change=None, limit=25):
    """CVEs whose EPSS rose the most over `window` days, largest first.

    Only CVEs with at least two points spanning the window are considered.
    min_change (probability 0-1) defaults to the configured alert delta.
    """
    min_change = config.EPSS_ALERT_DELTA if min_change is None else min_change
    conn = db.get_connection(db_path)
    try:
        # Only CVEs with at least two history dates can have a trend; filter in
        # SQL so we never iterate the whole (potentially huge) history table.
        cves = [r[0] for r in conn.execute(
            """SELECT cve_id FROM epss_history
               GROUP BY cve_id HAVING COUNT(DISTINCT score_date) >= 2""").fetchall()]
    finally:
        conn.close()
    results = []
    for cve_id in cves:
        t = trend(cve_id, db_path, windows=[window])
        if not t:
            continue
        w = t["windows"][window]
        if w["change"] is not None and w["change"] >= min_change:
            results.append({"cve_id": cve_id, "current": t["current"],
                            "previous": w["previous"], "change": w["change"],
                            "change_pp": w["change_pp"], "direction": w["direction"]})
    results.sort(key=lambda r: -r["change"])
    return results[:limit]


def main():
    ap = argparse.ArgumentParser(description="Historical EPSS monitoring.")
    ap.add_argument("--snapshot", action="store_true",
                    help="record today's epss scores into history")
    ap.add_argument("--cve", help="show the stored trend for one CVE")
    ap.add_argument("--rising", action="store_true", help="list CVEs with the biggest 30-day rise")
    ap.add_argument("--api", nargs="+", metavar="CVE",
                    help="backfill history for these CVEs from the FIRST EPSS API")
    args = ap.parse_args()
    db.init_db()

    if args.snapshot:
        print(f"Recorded {snapshot_current()} new historical points.")
    if args.api:
        backfill_api([c.upper() for c in args.api])
    if args.cve:
        t = trend(args.cve.upper())
        if not t:
            raise SystemExit(f"No stored EPSS history for {args.cve.upper()}.")
        print(f"{t['cve_id']}  current EPSS {t['current']:.4f} ({t['current_date']}, "
              f"{t['points']} points)")
        for w, d in t["windows"].items():
            if d["change"] is None:
                print(f"  {w:>2}d: not enough history")
            else:
                print(f"  {w:>2}d: {d['change_pp']:+.2f} pp  {d['direction']}"
                      + ("  [significant]" if d["significant"] else ""))
    if args.rising:
        rows = rising()
        print(f"Top {len(rows)} rising CVEs (30 days):")
        for r in rows:
            print(f"  {r['cve_id']:<18} {r['previous']:.4f} -> {r['current']:.4f}  "
                  f"({r['change_pp']:+.2f} pp)")
    if not any([args.snapshot, args.cve, args.rising, args.api]):
        ap.print_help()


if __name__ == "__main__":
    main()
