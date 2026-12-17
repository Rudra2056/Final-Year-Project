"""OWASP Top 10 view of the CVE data.

The category definitions and CWE members come from MITRE (mitre_client.py). This
module links CVEs to them through each CVE's weakness types (cve_cwe):

  - link_kev_cwes: copy the CWE ids CISA lists in the KEV catalogue into cve_cwe
  - categories:    the ten categories of an edition with how many CVEs fall in each
  - for_cve:       which categories one CVE falls in, and why (direct or via a parent CWE)

Usage:
    python owasp.py                    # category counts (2021)
    python owasp.py --edition 2025
    python owasp.py --cve CVE-2021-44228
"""

import argparse

import config
import db
from source_util import cwe_number


def link_kev_cwes(db_path=None):
    """Store the CWE ids from the KEV catalogue as cve_cwe links (source 'kev').
    Replaces the previous KEV links. Returns how many links were stored."""
    conn = db.get_connection(db_path)
    try:
        rows = conn.execute("SELECT cve_id, cwes FROM kev WHERE cwes IS NOT NULL AND cwes != ''").fetchall()
        links = set()
        for r in rows:
            for part in r["cwes"].split(","):
                n = cwe_number(part)
                if n is not None:
                    links.add((r["cve_id"], n))
        with conn:
            conn.execute("DELETE FROM cve_cwe WHERE source = 'kev'")
            conn.executemany("INSERT OR IGNORE INTO cve_cwe (cve_id, cwe_id, source) VALUES (?, ?, 'kev')",
                             sorted(links))
        return len(links)
    finally:
        conn.close()


def editions(db_path=None):
    conn = db.get_connection(db_path)
    try:
        return [r[0] for r in conn.execute("SELECT DISTINCT edition FROM owasp_category ORDER BY edition")]
    finally:
        conn.close()


def categories(edition=None, db_path=None):
    """The categories of an edition with CVE counts (only scored CVEs are counted).
    `direct` counts CVEs whose own CWE is listed by OWASP; `total` adds CVEs mapped
    through a parent CWE."""
    edition = edition or config.OWASP_DEFAULT_EDITION
    conn = db.get_connection(db_path)
    try:
        rows = conn.execute(
            """SELECT oc.code, oc.name, oc.mitre_id,
                      COUNT(DISTINCT a.cve_id) AS total,
                      COUNT(DISTINCT CASE WHEN co.via_cwe IS NULL THEN a.cve_id END) AS direct
               FROM owasp_category oc
               LEFT JOIN cwe_owasp co ON co.edition = oc.edition AND co.code = oc.code
               LEFT JOIN cve_cwe cc ON cc.cwe_id = co.cwe_id
               LEFT JOIN cve_analysis a ON a.cve_id = cc.cve_id
               WHERE oc.edition = ?
               GROUP BY oc.code ORDER BY oc.code""", (edition,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def coverage(db_path=None, edition=None):
    """How many scored CVEs have any CWE at all, and how many map to OWASP."""
    edition = edition or config.OWASP_DEFAULT_EDITION
    conn = db.get_connection(db_path)
    try:
        scored = conn.execute("SELECT COUNT(*) FROM cve_analysis").fetchone()[0]
        with_cwe = conn.execute(
            "SELECT COUNT(DISTINCT cc.cve_id) FROM cve_cwe cc JOIN cve_analysis a USING (cve_id)").fetchone()[0]
        mapped = conn.execute(
            """SELECT COUNT(DISTINCT cc.cve_id) FROM cve_cwe cc JOIN cve_analysis a USING (cve_id)
               JOIN cwe_owasp co ON co.cwe_id = cc.cwe_id AND co.edition = ?""", (edition,)).fetchone()[0]
        return {"scored": scored, "with_cwe": with_cwe, "owasp_mapped": mapped}
    finally:
        conn.close()


def for_cve(cve_id, db_path=None, edition=None):
    """OWASP categories for one CVE, with the CWE that put it there."""
    edition = edition or config.OWASP_DEFAULT_EDITION
    conn = db.get_connection(db_path)
    try:
        rows = conn.execute(
            """SELECT DISTINCT co.code, oc.name, cc.cwe_id, w.name AS cwe_name,
                      co.via_cwe, p.name AS via_name
               FROM cve_cwe cc
               JOIN cwe_owasp co ON co.cwe_id = cc.cwe_id AND co.edition = ?
               JOIN owasp_category oc ON oc.edition = co.edition AND oc.code = co.code
               LEFT JOIN cwe w ON w.cwe_id = cc.cwe_id
               LEFT JOIN cwe p ON p.cwe_id = co.via_cwe
               WHERE cc.cve_id = ?
               ORDER BY co.code, cc.cwe_id""", (edition, cve_id)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def main():
    ap = argparse.ArgumentParser(description="OWASP Top 10 view of the CVE data.")
    ap.add_argument("--edition", default=config.OWASP_DEFAULT_EDITION)
    ap.add_argument("--cve")
    args = ap.parse_args()
    if args.cve:
        hits = for_cve(args.cve.upper(), edition=args.edition)
        if not hits:
            print(f"{args.cve}: no OWASP Top 10 {args.edition} category (no mapped CWE).")
        for h in hits:
            how = f"via parent CWE-{h['via_cwe']}" if h["via_cwe"] else "direct"
            print(f"{h['code']} {h['name']}  <- CWE-{h['cwe_id']} {h['cwe_name'] or ''} ({how})")
        return
    cov = coverage(edition=args.edition)
    print(f"OWASP Top 10 {args.edition}: {cov['owasp_mapped']:,} of {cov['scored']:,} CVEs mapped "
          f"({cov['with_cwe']:,} have a CWE)")
    for c in categories(args.edition):
        print(f"  {c['code']}  {c['name']:<45} {c['total']:>6,}  (direct {c['direct']:,})")


if __name__ == "__main__":
    main()
