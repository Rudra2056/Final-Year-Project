"""Gather everything we know about a CVE and build its S0-S3 exploitation timeline.

Stages:
    S0  Published            NVD published date
    S1  Public exploit       earliest Exploit-DB date (Metasploit disclosure date as fallback)
    S2  Exploited in wild    CISA KEV date added
    S3  Ransomware use       CISA KEV ransomware flag (CISA publishes no date for this)
"""

from datetime import date

import config

STAGE_NAMES = ["Published", "Public exploit", "Exploited in the wild", "Ransomware use"]


def gather_facts(conn, cve_id):
    """Collect the NVD, EPSS, KEV and exploit data for one CVE into a dict."""
    cve = conn.execute("SELECT * FROM cves WHERE cve_id = ?", (cve_id,)).fetchone()
    epss = conn.execute("SELECT * FROM epss WHERE cve_id = ?", (cve_id,)).fetchone()
    kev = conn.execute("SELECT * FROM kev WHERE cve_id = ?", (cve_id,)).fetchone()
    exploit = conn.execute(
        """SELECT
               SUM(source = 'exploitdb')                                AS edb_count,
               SUM(source = 'metasploit')                               AS msf_count,
               MIN(CASE WHEN source = 'exploitdb'  THEN published END)  AS edb_first,
               MIN(CASE WHEN source = 'metasploit' THEN published END)  AS msf_first,
               MAX(COALESCE(verified, 0))                               AS any_verified,
               MAX(COALESCE(msf_rank, 0))                               AS best_msf_rank
           FROM exploits WHERE cve_id = ?""",
        (cve_id,),
    ).fetchone()

    return {
        "cve_id": cve_id,
        "published": cve["published"][:10] if cve else None,
        "cvss_score": cve["cvss_score"] if cve else None,
        "cvss_severity": cve["cvss_severity"] if cve else None,
        "epss": epss["epss"] if epss else None,
        "epss_percentile": epss["percentile"] if epss else None,
        "kev_date_added": kev["date_added"] if kev else None,
        "ransomware": bool(kev and kev["ransomware_use"]),
        "edb_count": exploit["edb_count"] or 0,
        "msf_count": exploit["msf_count"] or 0,
        "edb_first": exploit["edb_first"],
        "msf_first": exploit["msf_first"],
        "exploit_verified": bool(exploit["any_verified"]),
        "best_msf_rank": exploit["best_msf_rank"] or 0,
    }


def days_between(start, end):
    """Whole days from start to end (YYYY-MM-DD strings), or None if either is missing."""
    if not start or not end:
        return None
    return (date.fromisoformat(end[:10]) - date.fromisoformat(start[:10])).days


def build_timeline(facts):
    """Turn facts into the S0-S3 timeline."""
    has_exploit = facts["edb_count"] > 0 or facts["msf_count"] > 0
    if facts["edb_first"]:
        s1_date, s1_source = facts["edb_first"], "Exploit-DB"
    elif facts["msf_first"]:
        s1_date, s1_source = facts["msf_first"], "Metasploit (vulnerability disclosure date)"
    else:
        s1_date, s1_source = None, ("exploit found, date unknown" if has_exploit else None)

    stages = [
        {"stage": 0, "reached": facts["published"] is not None,
         "date": facts["published"], "source": "NVD"},
        {"stage": 1, "reached": has_exploit, "date": s1_date, "source": s1_source},
        {"stage": 2, "reached": facts["kev_date_added"] is not None,
         "date": facts["kev_date_added"],
         "source": "CISA KEV" if facts["kev_date_added"] else None},
        {"stage": 3, "reached": facts["ransomware"], "date": None,
         "source": "CISA KEV ransomware flag" if facts["ransomware"] else None},
    ]
    for s in stages:
        s["name"] = STAGE_NAMES[s["stage"]]

    reached = [s["stage"] for s in stages if s["reached"]]
    days_to_exploit = days_between(facts["published"], s1_date)
    return {
        "stages": stages,
        "current_stage": max(reached) if reached else 0,
        "days_to_exploit": days_to_exploit,
        "days_to_kev": days_between(facts["published"], facts["kev_date_added"]),
        "exploit_before_publication": days_to_exploit is not None and days_to_exploit < 0,
    }


def reliable_exploit(facts):
    """True if an exploit is verified by Exploit-DB or ranked great/excellent in Metasploit."""
    return facts["exploit_verified"] or facts["best_msf_rank"] >= config.MSF_RELIABLE_RANK
