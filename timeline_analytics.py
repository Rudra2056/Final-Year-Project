"""Exploitation time-gap analysis (Feature 1).

Builds on the existing S0-S3 timeline (timeline.py) to measure how long a CVE
took to travel between stages:

    publication  -> public exploit evidence   (S0 -> S1)
    publication  -> CISA KEV listing           (S0 -> S2)
    public exploit evidence -> KEV listing      (S1 -> S2)

Design rules (match the spec):
  * A gap is None ("Unknown") whenever either end date is missing. It is never
    shown as 0 to stand in for missing data.
  * Same-day events give a gap of 0; evidence that predates publication gives a
    negative gap (and is flagged), both of which are kept as-is.
  * The KEV listing date is the date CISA *added* the CVE, not the real first
    exploitation date, so it is labelled as such and never relabelled.
  * S3 (ransomware) has no CISA date, so no ransomware exploitation date is
    invented; it is reported as a flag only.

This module only reads the database and computes; it stores nothing of its own.
"""

import argparse
from statistics import median

import db
import timeline

# The three gaps we report, with the event each end comes from.
GAP_DEFS = [
    {"key": "pub_to_exploit", "label": "Publication to public exploit evidence",
     "start": "s0", "end": "s1"},
    {"key": "pub_to_kev", "label": "Publication to KEV listing",
     "start": "s0", "end": "s2"},
    {"key": "exploit_to_kev", "label": "Public exploit evidence to KEV listing",
     "start": "s1", "end": "s2"},
]


def _event(stage):
    """One timeline stage -> {date, source} or None dates kept as None."""
    return {"date": stage["date"], "source": stage["source"], "reached": stage["reached"]}


def gaps_for(facts, tl):
    """Return the time-gap analysis for one CVE (facts + built timeline).

    Shape:
      {
        "events": {s0,s1,s2,s3: {date, source, reached}},
        "gaps":   {key: {label, days (int|None), start_event, end_event, note}},
        "ransomware": bool,   # S3 flag only, no date
      }
    """
    s = tl["stages"]
    events = {"s0": _event(s[0]), "s1": _event(s[1]), "s2": _event(s[2]), "s3": _event(s[3])}

    gaps = {}
    for g in GAP_DEFS:
        start, end = events[g["start"]], events[g["end"]]
        days = timeline.days_between(start["date"], end["date"])
        note = None
        if days is None:
            note = "Unknown (missing date)"
        elif days < 0:
            note = "evidence predates publication" if g["key"].startswith("pub") \
                else "KEV listed before this exploit evidence date"
        elif days == 0:
            note = "same day"
        gaps[g["key"]] = {"label": g["label"], "days": days,
                          "start_event": start, "end_event": end, "note": note}

    return {"events": events, "gaps": gaps, "ransomware": bool(facts["ransomware"])}


def analyse_cve(conn, cve_id):
    """Time-gap analysis for one CVE id, or None if it is not in the cves table."""
    facts = timeline.gather_facts(conn, cve_id)
    if facts["published"] is None:
        return None
    tl = timeline.build_timeline(facts)
    result = gaps_for(facts, tl)
    result["cve_id"] = cve_id
    result["current_stage"] = tl["current_stage"]
    return result


def _collect(values):
    """Summary stats for a list of day-gaps that are not None."""
    nums = [v for v in values if v is not None]
    if not nums:
        return {"count": 0, "min": None, "max": None, "mean": None, "median": None}
    return {"count": len(nums), "min": min(nums), "max": max(nums),
            "mean": round(sum(nums) / len(nums), 1), "median": round(median(nums), 1)}


def summary(db_path=None, limit_examples=20):
    """Aggregate time-gap statistics across every analysed CVE.

    Reads cve_analysis (already holds the stage dates) so it is fast and does not
    recompute timelines for tens of thousands of CVEs.
    """
    conn = db.get_connection(db_path)
    try:
        rows = conn.execute(
            """SELECT a.cve_id, a.s0_date, a.s1_date, a.s2_date, a.s3_reached,
                      a.days_to_exploit, a.days_to_kev, a.risk_score, a.risk_band
               FROM cve_analysis a""").fetchall()
    finally:
        conn.close()

    buckets = {g["key"]: [] for g in GAP_DEFS}
    examples = []
    for r in rows:
        pub_to_exploit = r["days_to_exploit"]
        pub_to_kev = r["days_to_kev"]
        exploit_to_kev = timeline.days_between(r["s1_date"], r["s2_date"])
        buckets["pub_to_exploit"].append(pub_to_exploit)
        buckets["pub_to_kev"].append(pub_to_kev)
        buckets["exploit_to_kev"].append(exploit_to_kev)
        if pub_to_exploit is not None or pub_to_kev is not None:
            examples.append({
                "cve_id": r["cve_id"], "pub_to_exploit": pub_to_exploit,
                "pub_to_kev": pub_to_kev, "exploit_to_kev": exploit_to_kev,
                "risk_score": r["risk_score"], "risk_band": r["risk_band"],
                "exploit_before_publication": pub_to_exploit is not None and pub_to_exploit < 0})

    stats = {g["key"]: {"label": g["label"], **_collect(buckets[g["key"]])} for g in GAP_DEFS}
    # Fastest-exploited first (smallest non-negative pub->exploit), then by risk.
    examples.sort(key=lambda e: (e["pub_to_exploit"] if e["pub_to_exploit"] is not None else 10**9,
                                 -(e["risk_score"] or 0)))
    return {"total": len(rows), "stats": stats,
            "examples": examples[:limit_examples],
            "exploited_before_publication":
                sum(1 for e in examples if e["exploit_before_publication"])}


def main():
    ap = argparse.ArgumentParser(description="Exploitation time-gap analysis.")
    ap.add_argument("--cve", help="show the time gaps for one CVE")
    args = ap.parse_args()
    db.init_db()
    if args.cve:
        conn = db.get_connection()
        try:
            res = analyse_cve(conn, args.cve.upper())
        finally:
            conn.close()
        if res is None:
            raise SystemExit(f"{args.cve.upper()} is not in the database.")
        print(f"{res['cve_id']}  (stage S{res['current_stage']})")
        for key in ("pub_to_exploit", "pub_to_kev", "exploit_to_kev"):
            g = res["gaps"][key]
            days = "Unknown" if g["days"] is None else f"{g['days']} days"
            print(f"  {g['label']:<42} {days}" + (f"  ({g['note']})" if g["note"] else ""))
        return
    s = summary()
    print(f"Time-gap analysis over {s['total']} analysed CVEs:")
    for key in ("pub_to_exploit", "pub_to_kev", "exploit_to_kev"):
        st = s["stats"][key]
        if st["count"]:
            print(f"  {st['label']:<42} n={st['count']:<6} "
                  f"median={st['median']}  mean={st['mean']}  min={st['min']}  max={st['max']}")
        else:
            print(f"  {st['label']:<42} no data")
    print(f"  Exploited before publication: {s['exploited_before_publication']}")


if __name__ == "__main__":
    main()
