"""Correlate a scan's findings and services with CVEs, then rank them by risk.

Two methods:
  nuclei  A Nuclei template reported the CVE           -> confidence 'confirmed'
  cpe     Nmap's CPE (product + version) matched in NVD -> 'likely' (exact vendor)
                                                           'possible' (vendor unknown, '*')

Usage:
    python correlate.py 3            # correlate scan 3 (needs internet for NVD lookups)
    python correlate.py --show 3     # print the ranked result again
    python correlate.py --show 3 --all
"""

import argparse
import time

import config
import db
import nvd_client
import risk

CONFIDENCE_RANK = {"confirmed": 0, "likely": 1, "possible": 2}


class CorrelateError(Exception):
    """Raised when a scan cannot be correlated."""


def parse_cpe(cpe):
    """Split a CPE (2.2 'cpe:/a:v:p:ver' or 2.3 'cpe:2.3:a:v:p:ver:...') into
    (part, vendor, product, version). Returns None if there is no version,
    because 'every version of Apache' would match hundreds of unrelated CVEs."""
    cpe = cpe.strip().lower()
    if cpe.startswith("cpe:/"):
        fields = cpe[5:].split(":")
    elif cpe.startswith("cpe:2.3:"):
        fields = cpe[8:].split(":")
    else:
        return None
    if len(fields) < 4:
        return None
    part, vendor, product, version = fields[:4]
    if not all([part, vendor, product, version]) or version in ("*", "-"):
        return None
    return part, vendor, product, version


def cpe_query(part, vendor, product, version):
    return f"cpe:2.3:{part}:{vendor}:{product}:{version}"


def lookup_cpe(part, vendor, product, version, session=None):
    """Ask NVD which CVEs affect this product version.

    Returns (vulns, confidence, query). Tries the exact vendor first (after
    applying CPE_VENDOR_ALIASES); if NVD knows nothing, retries with any vendor.
    """
    nvd_vendor = config.CPE_VENDOR_ALIASES.get(vendor, vendor)
    query = cpe_query(part, nvd_vendor, product, version)
    vulns = list(nvd_client.fetch_cves_by_cpe(query, session))
    if vulns:
        return vulns, "likely", query

    time.sleep(config.NVD_DELAY_SECONDS)
    query = cpe_query(part, "*", product, version)
    return list(nvd_client.fetch_cves_by_cpe(query, session)), "possible", query


def correlate(scan_id, db_path=None, session=None, log=print):
    """Build the correlations for one scan and refresh risk scores. Returns rows stored."""
    db.init_db(db_path)
    conn = db.get_connection(db_path)
    try:
        scan = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if not scan:
            raise CorrelateError(f"No scan {scan_id}. Run recon.py first.")
        if scan["status"] != "done":
            raise CorrelateError(f"Scan {scan_id} is '{scan['status']}', not 'done'.")

        rows = []

        # 1. CVEs that Nuclei actually verified.
        for f in conn.execute("SELECT * FROM findings WHERE scan_id = ? AND cve_ids != ''", (scan_id,)):
            for cve in f["cve_ids"].split(","):
                rows.append((scan_id, f["host"], f["port"], cve.strip(), "nuclei", "confirmed", f["check_id"]))

        # 2. CVEs that NVD lists for the exact product versions Nmap saw.
        by_cpe = {}   # (part, vendor, product, version) -> [(host, port), ...]
        for s in conn.execute("SELECT host, port, cpe FROM services WHERE scan_id = ? AND cpe != ''", (scan_id,)):
            for cpe in s["cpe"].split():
                key = parse_cpe(cpe)
                if key:
                    by_cpe.setdefault(key, []).append((s["host"], s["port"]))

        for i, (key, places) in enumerate(by_cpe.items()):
            if i > 0:
                time.sleep(config.NVD_DELAY_SECONDS)
            log(f"[correlate {scan_id}] NVD lookup {cpe_query(*key)} ...")
            try:
                vulns, confidence, query = lookup_cpe(*key, session=session)
            except nvd_client.NvdError as exc:
                log(f"[correlate {scan_id}] skipped {cpe_query(*key)}: {exc}")
                continue
            nvd_client.save_cves(conn, [nvd_client.parse_cve(v) for v in vulns])
            log(f"[correlate {scan_id}]   {len(vulns)} CVEs ({confidence})")
            for host, port in places:
                for v in vulns:
                    rows.append((scan_id, host, port, v["cve"]["id"], "cpe", confidence, query))

        # 3. Make sure every Nuclei-reported CVE has its NVD details (needed for the risk score).
        known = {r["cve_id"] for r in conn.execute("SELECT cve_id FROM cves")}
        missing = sorted({r[3] for r in rows} - known)
        if missing:
            log(f"[correlate {scan_id}] fetching {len(missing)} CVEs from NVD by ID ...")
            conn.close()
            nvd_client.sync_ids(missing, db_path=db_path, session=session)
            conn = db.get_connection(db_path)

        with conn:
            conn.execute("DELETE FROM correlations WHERE scan_id = ?", (scan_id,))
            conn.executemany(
                """INSERT OR IGNORE INTO correlations
                   (scan_id, host, port, cve_id, method, confidence, evidence)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""", rows)
        stored = conn.execute("SELECT COUNT(*) FROM correlations WHERE scan_id = ?", (scan_id,)).fetchone()[0]
    finally:
        conn.close()

    risk.rebuild(db_path)   # new CVEs need a timeline and score
    return stored


def ranked(scan_id, db_path=None):
    """One row per (host, port, CVE) with its best confidence, highest risk first."""
    conn = db.get_connection(db_path)
    try:
        rows = conn.execute(
            """SELECT c.host, c.port, c.cve_id, c.method, c.confidence, c.evidence,
                      s.service, s.product, s.version,
                      a.risk_score, a.risk_band, a.current_stage
               FROM correlations c
               LEFT JOIN services s ON s.scan_id = c.scan_id AND s.host = c.host AND s.port = c.port
               LEFT JOIN cve_analysis a ON a.cve_id = c.cve_id
               WHERE c.scan_id = ?""", (scan_id,)).fetchall()
    finally:
        conn.close()

    best = {}
    for r in rows:
        key = (r["host"], r["port"], r["cve_id"])
        if key not in best or CONFIDENCE_RANK[r["confidence"]] < CONFIDENCE_RANK[best[key]["confidence"]]:
            best[key] = dict(r)
    return sorted(best.values(), key=lambda r: (CONFIDENCE_RANK[r["confidence"]],
                                                -(r["risk_score"] or 0)))


def print_report(scan_id, show_all=False, db_path=None, limit=25):
    rows = ranked(scan_id, db_path)
    if not rows:
        print(f"No correlations for scan {scan_id}")
        return
    counts = {c: sum(r["confidence"] == c for r in rows) for c in CONFIDENCE_RANK}
    print(f"Scan {scan_id}: {len(rows)} CVE matches  "
          f"(confirmed {counts['confirmed']}, likely {counts['likely']}, possible {counts['possible']})")
    shown = rows if show_all else rows[:limit]
    for r in shown:
        svc = " ".join(x for x in (r["product"], r["version"]) if x) or r["service"] or "-"
        score = f"{r['risk_score']:>5}" if r["risk_score"] is not None else "    -"
        stage = f"S{r['current_stage']}" if r["current_stage"] is not None else "  "
        print(f"  {r['confidence']:<9} {r['host']}:{r['port']:<5} {svc:<24} {r['cve_id']:<16} "
              f"{score} {r['risk_band'] or '':<8} {stage}")
    if len(rows) > len(shown):
        print(f"  ... {len(rows) - len(shown)} more (use --all)")


def main():
    parser = argparse.ArgumentParser(description="Correlate scan results with CVEs.")
    parser.add_argument("scan_id", nargs="?", type=int)
    parser.add_argument("--show", type=int, metavar="SCAN_ID", help="print stored correlations")
    parser.add_argument("--all", action="store_true", help="print every match")
    args = parser.parse_args()

    if args.show:
        print_report(args.show, args.all)
        return
    if args.scan_id is None:
        parser.error("give a scan id or --show SCAN_ID")
    try:
        count = correlate(args.scan_id)
    except CorrelateError as exc:
        raise SystemExit(str(exc))
    print(f"Stored {count} correlations")
    print_report(args.scan_id, args.all)


if __name__ == "__main__":
    main()
