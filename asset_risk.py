"""Asset-aware (contextual) risk scoring (Feature 4).

The global CVE risk score (risk.py / cve_analysis) is NOT changed. This module
adds a SEPARATE contextual score for a CVE *on a particular asset*, combining:

    Contextual = global_cve_risk x 0.60
               + asset_exposure    x 0.15
               + correlation_conf  x 0.15
               + asset_criticality x 0.10

All four inputs are normalised to 0-100, so the result is 0-100. The weights
live in config.CONTEXTUAL_RISK_WEIGHTS and are documented as initial heuristic
weights that require validation. The correlation confidence is the existing
Confirmed / Likely / Unverified tier mapped to a 0-100 score - a heuristic, not
a statistically validated probability, and a low-confidence match is never
presented as a confirmed vulnerability.

Reuses scans, correlations, cve_analysis and the asset inventory. Writes only to
the asset_risk table on an explicit rebuild.
"""

import argparse
import json
from datetime import datetime, timezone

import assets
import config
import db

TIER_LABEL = {"confirmed": "Confirmed", "likely": "Likely", "possible": "Unverified"}


def contextual_score(global_risk, exposure, confidence, criticality, weights=None):
    """Combine the four normalised (0-100) inputs into a contextual score.

    global_risk may be None (no CVE analysis yet) -> treated as 0 with a note.
    Returns {score, components:[{factor, value, weight, contribution}]}.
    """
    w = weights or config.CONTEXTUAL_RISK_WEIGHTS
    inputs = {
        "cve_risk": (global_risk if global_risk is not None else 0.0, "global CVE risk score"),
        "exposure": (exposure, "asset exposure"),
        "confidence": (confidence, "correlation confidence"),
        "criticality": (criticality, "asset criticality"),
    }
    components = []
    score = 0.0
    for factor, (value, label) in inputs.items():
        value = max(0.0, min(100.0, float(value)))
        contribution = value * w[factor]
        score += contribution
        components.append({"factor": factor, "label": label, "value": round(value, 1),
                           "weight": w[factor], "contribution": round(contribution, 1)})
    score = round(max(0.0, min(100.0, score)), 1)
    return {"score": score, "components": components}


def _rows_for(scan_id, conn):
    """Best-confidence correlation per (host, port, CVE) with the global risk."""
    rows = conn.execute(
        """SELECT c.host, c.port, c.cve_id, c.confidence, a.risk_score
           FROM correlations c
           LEFT JOIN cve_analysis a ON a.cve_id = c.cve_id
           WHERE c.scan_id = ?""", (scan_id,)).fetchall()
    rank = {"confirmed": 0, "likely": 1, "possible": 2}
    best = {}
    for r in rows:
        key = (r["host"], r["port"], r["cve_id"])
        if key not in best or rank[r["confidence"]] < rank[best[key]["confidence"]]:
            best[key] = dict(r)
    return list(best.values())


def for_scan(scan_id, db_path=None):
    """Contextual scores for every correlation in a scan, highest first.

    Each item carries the global risk, the contextual score, the per-factor
    breakdown, and whether the asset was known (defaults flagged otherwise).
    """
    conn = db.get_connection(db_path)
    try:
        rows = _rows_for(scan_id, conn)
    finally:
        conn.close()

    out = []
    asset_cache = {}
    for r in rows:
        ip = r["host"]
        if ip not in asset_cache:
            asset_cache[ip] = assets.resolve_asset(ip, db_path)
        criticality, exposure, known = asset_cache[ip]
        conf_score = config.CONFIDENCE_SCORE.get(r["confidence"], 0)
        calc = contextual_score(r["risk_score"], exposure, conf_score, criticality)
        out.append({
            "host": ip, "port": r["port"], "cve_id": r["cve_id"],
            "confidence": r["confidence"], "confidence_label": TIER_LABEL[r["confidence"]],
            "global_risk": r["risk_score"], "contextual_score": calc["score"],
            "exposure": exposure, "criticality": criticality,
            "confidence_score": conf_score, "asset_known": known,
            "components": calc["components"],
            "delta": None if r["risk_score"] is None
                     else round(calc["score"] - r["risk_score"], 1),
        })
    out.sort(key=lambda x: -x["contextual_score"])
    return out


def rebuild(scan_id, db_path=None):
    """Compute and persist contextual scores for a scan into asset_risk.
    Returns how many rows were written."""
    db.init_db(db_path)
    items = for_scan(scan_id, db_path)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    conn = db.get_connection(db_path)
    try:
        with conn:
            conn.execute("DELETE FROM asset_risk WHERE scan_id = ?", (scan_id,))
            conn.executemany(
                """INSERT INTO asset_risk
                   (scan_id, host, port, cve_id, confidence, global_risk, exposure,
                    confidence_score, criticality, contextual_score, asset_known,
                    explanation, analysed_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                [(scan_id, i["host"], i["port"], i["cve_id"], i["confidence"],
                  i["global_risk"], i["exposure"], i["confidence_score"],
                  i["criticality"], i["contextual_score"], int(i["asset_known"]),
                  json.dumps(i["components"]), now) for i in items])
    finally:
        conn.close()
    return len(items)


def compare(scan_id, db_path=None, limit=25):
    """Side-by-side of global CVE risk vs contextual asset risk, biggest movers first."""
    items = for_scan(scan_id, db_path)
    movers = [i for i in items if i["delta"] is not None]
    movers.sort(key=lambda i: -abs(i["delta"]))
    return movers[:limit]


def main():
    ap = argparse.ArgumentParser(description="Asset-aware contextual risk scoring.")
    ap.add_argument("scan_id", type=int, nargs="?", help="scan to score")
    ap.add_argument("--rebuild", action="store_true", help="persist scores into asset_risk")
    ap.add_argument("--compare", action="store_true", help="show global vs contextual risk")
    args = ap.parse_args()
    db.init_db()
    if args.scan_id is None:
        conn = db.get_connection()
        row = conn.execute("SELECT MAX(id) FROM scans").fetchone()
        conn.close()
        args.scan_id = row[0]
        if args.scan_id is None:
            raise SystemExit("No scans found.")

    if args.rebuild:
        print(f"Wrote {rebuild(args.scan_id)} contextual scores for scan {args.scan_id}.")
        return
    rows = compare(args.scan_id) if args.compare else for_scan(args.scan_id)
    print(f"Scan {args.scan_id}: contextual asset risk (top {min(len(rows), 25)})")
    print(f"  {'host:port':<22} {'CVE':<16} {'global':>6} {'context':>7} {'conf':<10} asset")
    for i in rows[:25]:
        flag = "" if i["asset_known"] else " (default)"
        g = "-" if i["global_risk"] is None else f"{i['global_risk']:.0f}"
        print(f"  {i['host']+':'+str(i['port']):<22} {i['cve_id']:<16} {g:>6} "
              f"{i['contextual_score']:>7} {i['confidence_label']:<10} "
              f"crit={i['criticality']} expo={i['exposure']}{flag}")


if __name__ == "__main__":
    main()
