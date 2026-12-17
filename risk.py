"""Explainable risk score (0-100) for each CVE, plus the cve_analysis table rebuild.

Usage:
    python risk.py                     # rebuild cve_analysis for every CVE in cves
    python risk.py --top 10            # show the 10 riskiest CVEs
    python risk.py --cve CVE-2011-2523 # explain one CVE (stages + points per factor)
"""

import argparse
import json
from datetime import datetime, timezone

import config
import db
from source_util import tracked
import timeline


def band_for(score):
    for minimum, band in config.RISK_BANDS:
        if score >= minimum:
            return band
    return config.RISK_BANDS[-1][1]


def calculate_risk(facts, tl):
    """Return {score, band, components}; each component says how many points and why."""
    w = config.RISK_WEIGHTS
    components = []

    def add(factor, points, reason):
        components.append({"factor": factor, "points": round(points, 1),
                           "max": w[factor], "reason": reason})

    # Severity
    if facts["cvss_score"] is not None:
        add("cvss", facts["cvss_score"] / 10 * w["cvss"],
            f"CVSS {facts['cvss_score']} ({facts['cvss_severity'] or 'no severity'})")
    else:
        add("cvss", 0, "No CVSS score from NVD")

    # Likelihood
    if facts["epss"] is not None:
        add("epss", facts["epss"] * w["epss"],
            f"EPSS {facts['epss']:.4f} ({facts['epss_percentile'] * 100:.1f}th percentile)")
    else:
        add("epss", 0, "No EPSS score")

    # S1: public exploit
    if tl["stages"][1]["reached"]:
        add("exploit", w["exploit"],
            f"Public exploit: {facts['edb_count']} Exploit-DB, {facts['msf_count']} Metasploit")
        if timeline.reliable_exploit(facts):
            add("exploit_reliable", w["exploit_reliable"],
                "Reliable exploit (Exploit-DB verified or Metasploit rank great/excellent)")
        else:
            add("exploit_reliable", 0, "Exploit not verified / low Metasploit rank")
    else:
        add("exploit", 0, "No public exploit found")
        add("exploit_reliable", 0, "No public exploit found")

    # S2: exploited in the wild
    if tl["stages"][2]["reached"]:
        add("kev", w["kev"], f"In CISA KEV since {facts['kev_date_added']}")
    else:
        add("kev", 0, "Not in CISA KEV")

    # S3: ransomware
    if tl["stages"][3]["reached"]:
        add("ransomware", w["ransomware"], "Known ransomware use (CISA KEV)")
    else:
        add("ransomware", 0, "No known ransomware use")

    score = round(sum(c["points"] for c in components), 1)
    return {"score": score, "band": band_for(score), "components": components}


def analyse(conn, cve_id):
    """Facts + timeline + risk for one CVE."""
    facts = timeline.gather_facts(conn, cve_id)
    tl = timeline.build_timeline(facts)
    return facts, tl, calculate_risk(facts, tl)


def rebuild(db_path=None):
    """Recalculate cve_analysis for every CVE in cves. Returns how many were analysed."""
    db.init_db(db_path)
    conn = db.get_connection(db_path)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    try:
        rows = []
        for (cve_id,) in conn.execute("SELECT cve_id FROM cves").fetchall():
            _, tl, risk = analyse(conn, cve_id)
            s = tl["stages"]
            rows.append((
                cve_id, tl["current_stage"], s[0]["date"], s[1]["date"], s[1]["source"],
                s[2]["date"], int(s[3]["reached"]), tl["days_to_exploit"], tl["days_to_kev"],
                risk["score"], risk["band"], json.dumps(risk["components"]), now,
            ))
        with conn:
            conn.execute("DELETE FROM cve_analysis")
            conn.executemany(
                "INSERT INTO cve_analysis VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
    finally:
        conn.close()
    return len(rows)


def print_explanation(conn, cve_id):
    facts, tl, risk = analyse(conn, cve_id)
    if facts["published"] is None:
        print(f"{cve_id} is not in the cves table. Fetch it: python nvd_client.py --cve {cve_id}")
        return
    print(f"{cve_id}  risk {risk['score']}/100  {risk['band']}  (stage S{tl['current_stage']})")
    print("Timeline:")
    for s in tl["stages"]:
        mark = "x" if s["reached"] else " "
        when = s["date"] or ("date not published" if s["reached"] else "-")
        src = f"  [{s['source']}]" if s["source"] else ""
        print(f"  [{mark}] S{s['stage']} {s['name']:<22} {when}{src}")
    if tl["days_to_exploit"] is not None:
        note = "  (exploit BEFORE publication)" if tl["exploit_before_publication"] else ""
        print(f"  Days S0 -> S1: {tl['days_to_exploit']}{note}")
    if tl["days_to_kev"] is not None:
        print(f"  Days S0 -> S2: {tl['days_to_kev']}")
    print("Score breakdown:")
    for c in risk["components"]:
        print(f"  {c['points']:>5} / {c['max']:<3} {c['factor']:<17} {c['reason']}")


def main():
    parser = argparse.ArgumentParser(description="Timeline and risk score for CVEs.")
    parser.add_argument("--cve", help="explain one CVE")
    parser.add_argument("--top", type=int, help="show the N highest-risk CVEs (after rebuild)")
    args = parser.parse_args()

    if args.cve:
        db.init_db()
        conn = db.get_connection()
        try:
            print_explanation(conn, args.cve.upper())
        finally:
            conn.close()
        return

    with tracked("risk") as result:
        count = rebuild()
        result.update(records=count, message=f"{count} CVEs rescored")
    print(f"Analysed {count} CVEs into cve_analysis")
    conn = db.get_connection()
    try:
        for band, n in conn.execute(
                "SELECT risk_band, COUNT(*) FROM cve_analysis GROUP BY risk_band ORDER BY MIN(risk_score) DESC"):
            print(f"  {band:<9} {n}")
        if args.top:
            print(f"Top {args.top}:")
            for r in conn.execute(
                    "SELECT cve_id, risk_score, risk_band, current_stage FROM cve_analysis "
                    "ORDER BY risk_score DESC LIMIT ?", (args.top,)):
                print(f"  {r['cve_id']:<18} {r['risk_score']:>5}  {r['risk_band']:<9} S{r['current_stage']}")
    finally:
        conn.close()


if __name__ == "__main__":
    main()
