"""Academic evaluation: compare three ways of ranking a scan's findings.

  1. Traditional CVSS-based ranking  - by NVD CVSS base score only.
  2. VulnChronix risk ranking         - the global, explainable 0-100 risk score
                                        (CVSS + EPSS + exploit + KEV + ransomware).
  3. Asset-aware (contextual) ranking - risk combined with asset exposure,
                                        criticality and correlation confidence.

This module measures how much the three orderings AGREE (top-N overlap and a
rank-correlation), so the enhancement can be discussed honestly. It makes NO
claim that one ranking is superior; that requires evaluation against manually
verified lab findings (see docs). Weights are initial heuristics (config.py).

Read-only: computes from existing tables, writes nothing.
"""

import argparse

import asset_risk
import db


def rankings(scan_id, db_path=None):
    """Return the scan's (host, port, CVE) matches with all three scores, plus a
    rank under each scheme (1 = highest)."""
    conn = db.get_connection(db_path)
    try:
        rows = conn.execute(
            """SELECT c.host, c.port, c.cve_id, c.confidence,
                      v.cvss_score, a.risk_score
               FROM correlations c
               LEFT JOIN cves v ON v.cve_id = c.cve_id
               LEFT JOIN cve_analysis a ON a.cve_id = c.cve_id
               WHERE c.scan_id = ?""", (scan_id,)).fetchall()
    finally:
        conn.close()

    # Best confidence per (host, port, CVE), mirroring the rest of the app.
    rank = {"confirmed": 0, "likely": 1, "possible": 2}
    best = {}
    for r in rows:
        key = (r["host"], r["port"], r["cve_id"])
        if key not in best or rank[r["confidence"]] < rank[best[key]["confidence"]]:
            best[key] = dict(r)

    contextual = {(i["host"], i["port"], i["cve_id"]): i["contextual_score"]
                  for i in asset_risk.for_scan(scan_id, db_path)}

    items = []
    for key, r in best.items():
        items.append({
            "host": r["host"], "port": r["port"], "cve_id": r["cve_id"],
            "confidence": r["confidence"],
            "cvss": r["cvss_score"],
            "cvss_scaled": None if r["cvss_score"] is None else round(r["cvss_score"] * 10, 1),
            "global_risk": r["risk_score"],
            "contextual": contextual.get(key),
        })

    _assign_rank(items, "cvss", "rank_cvss")
    _assign_rank(items, "global_risk", "rank_global")
    _assign_rank(items, "contextual", "rank_contextual")
    return items


def _assign_rank(items, score_key, rank_key):
    """1-based rank by score descending; None scores sort last and share no rank."""
    ordered = sorted(items, key=lambda x: (x[score_key] is None, -(x[score_key] or 0)))
    for n, it in enumerate(ordered, start=1):
        it[rank_key] = n if it[score_key] is not None else None


def top_overlap(items, n, key_a, key_b):
    """Fraction of the top-n under key_a that are also in the top-n under key_b."""
    def topset(rank_key):
        return {(i["host"], i["port"], i["cve_id"])
                for i in items if i[rank_key] is not None and i[rank_key] <= n}
    a, b = topset(key_a), topset(key_b)
    if not a:
        return None
    return round(len(a & b) / len(a), 3)


def spearman(items, rank_a, rank_b):
    """Spearman rank correlation between two rankings over items ranked in both."""
    pairs = [(i[rank_a], i[rank_b]) for i in items
             if i[rank_a] is not None and i[rank_b] is not None]
    n = len(pairs)
    if n < 2:
        return None
    d2 = sum((a - b) ** 2 for a, b in pairs)
    return round(1 - (6 * d2) / (n * (n * n - 1)), 3)


def compare(scan_id, db_path=None, top_n=10):
    """Summary of agreement between the three rankings for a scan."""
    items = rankings(scan_id, db_path)
    return {
        "scan_id": scan_id, "count": len(items),
        "top_n": top_n,
        "overlap": {
            "cvss_vs_global": top_overlap(items, top_n, "rank_cvss", "rank_global"),
            "global_vs_contextual": top_overlap(items, top_n, "rank_global", "rank_contextual"),
            "cvss_vs_contextual": top_overlap(items, top_n, "rank_cvss", "rank_contextual"),
        },
        "spearman": {
            "cvss_vs_global": spearman(items, "rank_cvss", "rank_global"),
            "global_vs_contextual": spearman(items, "rank_global", "rank_contextual"),
            "cvss_vs_contextual": spearman(items, "rank_cvss", "rank_contextual"),
        },
        "rows": items,
    }


def main():
    ap = argparse.ArgumentParser(description="Benchmark CVSS vs VulnChronix vs asset-aware ranking.")
    ap.add_argument("scan_id", type=int, nargs="?")
    ap.add_argument("--top", type=int, default=10)
    args = ap.parse_args()
    db.init_db()
    if args.scan_id is None:
        conn = db.get_connection()
        args.scan_id = conn.execute("SELECT MAX(id) FROM scans").fetchone()[0]
        conn.close()
        if args.scan_id is None:
            raise SystemExit("No scans found.")

    res = compare(args.scan_id, top_n=args.top)
    print(f"Scan {res['scan_id']}: {res['count']} matches. Agreement (top {res['top_n']}):")
    for k, v in res["overlap"].items():
        print(f"  overlap  {k:<24} {'-' if v is None else v}")
    for k, v in res["spearman"].items():
        print(f"  spearman {k:<24} {'-' if v is None else v}")
    print(f"\nTop {args.top} by each ranking:")
    print(f"  {'#':<3} {'CVSS-based':<20} {'VulnChronix':<20} {'Asset-aware':<20}")
    by_c = sorted([i for i in res["rows"] if i["rank_cvss"]], key=lambda i: i["rank_cvss"])
    by_g = sorted([i for i in res["rows"] if i["rank_global"]], key=lambda i: i["rank_global"])
    by_a = sorted([i for i in res["rows"] if i["rank_contextual"]], key=lambda i: i["rank_contextual"])
    for n in range(args.top):
        def cell(lst):
            return lst[n]["cve_id"] if n < len(lst) else ""
        print(f"  {n+1:<3} {cell(by_c):<20} {cell(by_g):<20} {cell(by_a):<20}")
    print("\nNote: agreement only. No ranking is claimed superior without evaluation "
          "against manually verified lab findings.")


if __name__ == "__main__":
    main()
