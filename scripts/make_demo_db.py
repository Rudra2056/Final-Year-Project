"""Build the small demo database used by the hosted (Render) dashboard.

The full working database (`config.DB_PATH`, ~150 MB) is git-ignored and too large
to host on a free tier with no persistent disk. This script copies a representative
subset into `data/demo.db` (committed to the repo), so the hosted read-only dashboard
shows real content.

Kept:
  - every KEV CVE,
  - every CVE correlated in the lab scans listed in SCANS,
  - the top N CVEs by risk score,
  - the full scan records (services, fingerprints, findings, correlations) for SCANS,
  - the asset inventory,
  - a couple of sample remediation items so that view is not empty,
  - CWE links, package advisories and OpenCVE records for the kept CVEs, the full
    MITRE CWE / CAPEC / OWASP catalogues and the collector status.

API keys are never copied: a hosted site gets its keys from the
VULNCHRONIX_API_KEY_HASHES environment variable instead.

No values are altered or invented; rows are copied verbatim from the full database.

Usage (from the repo root):
    python scripts/make_demo_db.py
"""
import os
import sqlite3
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config  # noqa: E402
import db  # noqa: E402
import remediation  # noqa: E402

SRC = str(config.DB_PATH)
DST = os.path.join(str(config.DATA_DIR), "demo.db")
SCANS = (2, 3)            # the host-only Metasploitable 2 scans
TOP_BY_RISK = 500

# A few confirmed findings to seed the remediation view with (verbatim lab results).
SEED_REMEDIATION = [
    ("CVE-2012-1823", "192.168.56.101", 80, "In progress", "PHP-CGI RCE confirmed; patch scheduled"),
    ("CVE-2004-2687", "192.168.56.101", 3632, "Under review", "distcc RCE confirmed; assessing exposure"),
]


def build():
    if not os.path.exists(SRC):
        raise SystemExit(f"Source database not found: {SRC}\n"
                         "Populate the full database first (see the README).")
    if os.path.exists(DST):
        os.remove(DST)
    db.init_db(DST)  # create the schema (same schema.sql as production)

    con = sqlite3.connect(DST)
    con.execute("ATTACH DATABASE ? AS src", (SRC,))
    scan_list = ",".join(str(s) for s in SCANS)

    con.executescript(f"""
        CREATE TEMP TABLE keep AS
            SELECT cve_id FROM src.kev
            UNION SELECT cve_id FROM src.correlations WHERE scan_id IN ({scan_list})
            UNION SELECT cve_id FROM (
                SELECT cve_id FROM src.cve_analysis ORDER BY risk_score DESC LIMIT {TOP_BY_RISK}
            );
    """)

    # CVE-keyed tables: only the kept CVEs (identical schema -> SELECT * is safe).
    for t in ("cves", "kev", "epss", "exploits", "cve_analysis", "epss_history",
              "cve_cwe", "advisories", "opencve", "source_lookup"):
        con.execute(f"INSERT INTO {t} SELECT * FROM src.{t} "
                    f"WHERE cve_id IN (SELECT cve_id FROM keep)")

    # Scan-scoped tables: the full scan records.
    for t in ("scans", "services", "web_fingerprints", "findings", "correlations", "asset_risk"):
        col = "id" if t == "scans" else "scan_id"
        con.execute(f"INSERT INTO {t} SELECT * FROM src.{t} WHERE {col} IN ({scan_list})")

    con.execute("INSERT INTO assets SELECT * FROM src.assets")

    # Reference catalogues (not CVE-specific) and the collector status, copied whole.
    for t in ("cwe", "cwe_parent", "capec", "cwe_capec", "owasp_category", "cwe_owasp", "source_status"):
        con.execute(f"INSERT INTO {t} SELECT * FROM src.{t}")
    con.commit()
    con.close()

    # Seed sample remediation items (recorded through the normal workflow).
    for cve, host, port, status, note in SEED_REMEDIATION:
        remediation.set_status(cve, host, port, status, note=note, db_path=DST)

    # Compact.
    con = sqlite3.connect(DST)
    con.execute("VACUUM")
    counts = {t: con.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
              for t in ("cves", "kev", "cve_analysis", "scans", "services",
                        "correlations", "assets", "remediation", "cve_cwe", "cwe", "capec",
                        "cwe_owasp", "advisories", "api_keys")}
    con.close()

    if counts["api_keys"]:
        raise SystemExit("api_keys must be empty in the demo database")
    print(f"Built {DST}")
    for t, n in counts.items():
        print(f"  {t:14} {n}")
    print(f"  size           {round(os.path.getsize(DST) / 1e6, 1)} MB")


if __name__ == "__main__":
    build()
