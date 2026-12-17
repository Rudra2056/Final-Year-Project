"""One program that collects intelligence from every source VulnChronix uses.

Sources, in the order `--all` runs them:

  nvd        NIST NVD: CVEs published in the last COLLECT_NVD_DAYS days (with CWEs)
  kev        CISA Known Exploited Vulnerabilities catalogue
  epss       FIRST EPSS daily scores (and a dated snapshot for EPSS history)
  exploits   Exploit-DB and Metasploit (local Kali files)
  mitre      MITRE CWE + CAPEC catalogues and the OWASP Top 10 mapping
  cwe-links  CWE ids from the KEV catalogue linked to their CVEs
  ghsa       GitHub Security Advisories (package fix versions)      per-CVE
  osv        OSV.dev (open-source and CPE fix versions)              per-CVE
  opencve    OpenCVE (titles, vendors/products, change history)     per-CVE, needs OPENCVE_TOKEN
  risk       recompute timelines and risk scores from the new data

Per-CVE sources are asked about a targeted set (scan matches, KEV, top by risk),
skip CVEs asked about recently, and resume where they stopped on the next run.
Each run's outcome is saved in source_status and shown on the dashboard's Sources page.
One source failing never stops the others.

Usage:
    python collector.py                    # show the status of every source
    python collector.py --all              # run every source
    python collector.py --source mitre ghsa osv
    python collector.py --cve CVE-2021-44228   # enrich one CVE from GitHub, OSV and OpenCVE now
    python collector.py --all --skip nvd --limit 100
"""

import argparse
import time
from datetime import datetime, timedelta, timezone

import config
import db
import epss_client
import epss_history
import exploit_client
import ghsa_client
import kev_client
import mitre_client
import nvd_client
import opencve_client
import osv_client
import owasp
import risk
from source_util import now, target_cves

ORDER = ["nvd", "kev", "epss", "exploits", "mitre", "cwe-links", "ghsa", "osv", "opencve", "risk"]
PER_CVE = ("ghsa", "osv", "opencve")

DESCRIPTIONS = {
    "nvd": ("NIST NVD", "CVE records, CVSS and CWE (official)"),
    "kev": ("CISA KEV", "known exploited vulnerabilities"),
    "epss": ("FIRST EPSS", "daily exploitation probability"),
    "exploits": ("Exploit-DB / Metasploit", "public exploit evidence"),
    "mitre": ("MITRE CWE + CAPEC", "weakness and attack-pattern catalogues, OWASP mapping"),
    "cwe-links": ("KEV CWE links", "weakness types listed by CISA"),
    "ghsa": ("GitHub Security Advisories", "affected packages and first patched versions"),
    "osv": ("OSV.dev", "open-source and CPE fix versions"),
    "opencve": ("OpenCVE", "titles, vendors/products, change history"),
    "risk": ("Risk rebuild", "timelines and risk scores recomputed"),
}


# ---- one function per source; each returns {"status", "records", "message"} ----

def _nvd(db_path, **_):
    end = datetime.now(timezone.utc).replace(tzinfo=None)
    start = end - timedelta(days=config.COLLECT_NVD_DAYS)
    n = nvd_client.sync(start, end, db_path=db_path)
    return {"status": "ok", "records": n,
            "message": f"{n} CVEs published in the last {config.COLLECT_NVD_DAYS} days"}


def _kev(db_path, **_):
    version, n = kev_client.sync(db_path=db_path)
    return {"status": "ok", "records": n, "message": f"catalogue {version}: {n} entries"}


def _epss(db_path, **_):
    meta, n = epss_client.sync(db_path=db_path)
    added = epss_history.snapshot_current(db_path)
    return {"status": "ok", "records": n,
            "message": f"scores for {meta.get('score_date', '?')[:10]}: {n} CVEs, {added} new history points"}


def _exploits(db_path, **_):
    results = exploit_client.sync(db_path=db_path)
    stored = sum(v for v in results.values() if isinstance(v, int))
    skipped = [f"{k}: {v}" for k, v in results.items() if not isinstance(v, int)]
    return {"status": "partial" if skipped else "ok", "records": stored,
            "message": "; ".join([f"{stored} exploit records"] + skipped)}


def _mitre(db_path, **_):
    return mitre_client.sync(db_path)


def _cwe_links(db_path, **_):
    n = owasp.link_kev_cwes(db_path)
    return {"status": "ok", "records": n, "message": f"{n} CVE-to-CWE links from KEV"}


def _per_cve(module):
    def run(db_path, cves=None, limit=None, refresh_days=None, **_):
        targets = cves if cves is not None else target_cves(db_path)
        return module.sync(targets, db_path=db_path, limit=limit, refresh_days=refresh_days)
    return run


def _risk(db_path, **_):
    n = risk.rebuild(db_path)
    return {"status": "ok", "records": n, "message": f"{n} CVEs rescored"}


RUNNERS = {
    "nvd": _nvd, "kev": _kev, "epss": _epss, "exploits": _exploits, "mitre": _mitre,
    "cwe-links": _cwe_links, "ghsa": _per_cve(ghsa_client), "osv": _per_cve(osv_client),
    "opencve": _per_cve(opencve_client), "risk": _risk,
}


def record(db_path, source, result, duration):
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


def run(sources, db_path=None, runners=None, echo=print, **options):
    """Run the given sources in the standard order. A failing source is recorded as
    'error' and the rest still run. Returns {source: result}."""
    runners = runners or RUNNERS
    db.init_db(db_path)
    results = {}
    for source in [s for s in ORDER if s in sources]:
        start = time.monotonic()
        try:
            result = runners[source](db_path, **options)
        except Exception as exc:          # one broken source must not stop the run
            result = {"status": "error", "records": 0, "message": f"{type(exc).__name__}: {exc}"}
        duration = time.monotonic() - start
        record(db_path, source, result, duration)
        results[source] = result
        if echo:
            echo(f"[{result['status']:>7}] {source:<10} {result['message']}  ({duration:.1f}s)")
    return results


def status(db_path=None):
    """Every source with its last recorded run (or None if never run)."""
    db.init_db(db_path)
    conn = db.get_connection(db_path)
    try:
        rows = {r["source"]: dict(r) for r in conn.execute("SELECT * FROM source_status")}
    finally:
        conn.close()
    return [{"source": s, "name": DESCRIPTIONS[s][0], "provides": DESCRIPTIONS[s][1],
             "last": rows.get(s)} for s in ORDER]


def credentials():
    """Which optional keys are configured. Only yes/no, never the values."""
    return {"NVD_API_KEY": bool(config.NVD_API_KEY), "GITHUB_TOKEN": bool(config.GITHUB_TOKEN),
            "OPENCVE_TOKEN": bool(config.OPENCVE_TOKEN)}


def main():
    ap = argparse.ArgumentParser(description="Collect intelligence from every VulnChronix source.")
    ap.add_argument("--all", action="store_true", help="run every source")
    ap.add_argument("--source", nargs="+", choices=ORDER, help="run only these sources")
    ap.add_argument("--skip", nargs="+", choices=ORDER, default=[], help="leave these out")
    ap.add_argument("--cve", nargs="+", help="enrich these CVEs from GitHub, OSV and OpenCVE now")
    ap.add_argument("--limit", type=int, help="max CVEs per per-CVE source in this run")
    args = ap.parse_args()

    if args.cve:
        ids = [c.upper() for c in args.cve]
        run(PER_CVE, cves=ids, refresh_days=0, limit=len(ids))
        return
    if args.all or args.source:
        chosen = set(ORDER if args.all else args.source) - set(args.skip)
        run(chosen, limit=args.limit)
        return

    creds = credentials()
    print("Optional keys:", ", ".join(f"{k}={'set' if v else 'not set'}" for k, v in creds.items()))
    for s in status():
        last = s["last"]
        when = f"{last['last_run'][:16].replace('T', ' ')}  {last['status']:<7} {last['message']}" if last else "never run"
        print(f"  {s['source']:<10} {s['name']:<28} {when}")


if __name__ == "__main__":
    main()
