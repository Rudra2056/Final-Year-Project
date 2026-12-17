"""Everything the extra sources know about one CVE, in one place.

Used by both the dashboard's CVE page and the REST API, so they always agree.
All reads, no writes.
"""

import config

SOURCE_LABELS = {"nvd": "NVD", "kev": "CISA KEV", "ghsa": "GitHub", "opencve": "OpenCVE"}


def weaknesses(conn, cve_id):
    """CWEs linked to the CVE, with MITRE's name and which sources list each one."""
    rows = conn.execute(
        """SELECT cc.cwe_id, w.name, w.abstraction, w.likelihood,
                  GROUP_CONCAT(DISTINCT cc.source) AS sources
           FROM cve_cwe cc LEFT JOIN cwe w ON w.cwe_id = cc.cwe_id
           WHERE cc.cve_id = ? GROUP BY cc.cwe_id ORDER BY cc.cwe_id""", (cve_id,)).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["sources"] = [SOURCE_LABELS.get(s, s) for s in sorted((d["sources"] or "").split(",")) if s]
        out.append(d)
    return out


def owasp(conn, cve_id, edition=None):
    """OWASP Top 10 categories the CVE falls in, with the CWE that put it there."""
    edition = edition or config.OWASP_DEFAULT_EDITION
    rows = conn.execute(
        """SELECT DISTINCT co.code, oc.name, cc.cwe_id, co.via_cwe
           FROM cve_cwe cc
           JOIN cwe_owasp co ON co.cwe_id = cc.cwe_id AND co.edition = ?
           JOIN owasp_category oc ON oc.edition = co.edition AND oc.code = co.code
           WHERE cc.cve_id = ? ORDER BY co.code, cc.cwe_id""", (edition, cve_id)).fetchall()
    cats = {}
    for r in rows:
        c = cats.setdefault(r["code"], {"edition": edition, "code": r["code"], "name": r["name"], "via": []})
        c["via"].append({"cwe_id": r["cwe_id"], "through_parent": r["via_cwe"]})
    return list(cats.values())


def attack_patterns(conn, cve_id, limit=8):
    """CAPEC attack patterns that exploit the CVE's weaknesses (highest severity first)."""
    rows = conn.execute(
        """SELECT DISTINCT p.capec_id, p.name, p.severity, p.likelihood
           FROM cve_cwe cc JOIN cwe_capec x ON x.cwe_id = cc.cwe_id
           JOIN capec p ON p.capec_id = x.capec_id
           WHERE cc.cve_id = ?
           ORDER BY CASE p.severity WHEN 'Very High' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2
                                    WHEN 'Low' THEN 3 ELSE 4 END, p.capec_id
           LIMIT ?""", (cve_id, limit)).fetchall()
    return [dict(r) for r in rows]


def advisories(conn, cve_id, limit=None):
    """Package / product fix records from GitHub and OSV. Fixed versions first."""
    sql = """SELECT source, advisory_id, ecosystem, package, vulnerable_range, fixed_version,
                    severity, url, published
             FROM advisories WHERE cve_id = ?
             ORDER BY fixed_version IS NULL, CASE source WHEN 'ghsa' THEN 0 ELSE 1 END,
                      ecosystem, package"""
    args = (cve_id,)
    if limit:
        sql += " LIMIT ?"
        args += (limit,)
    return [dict(r) for r in conn.execute(sql, args)]


def advisory_count(conn, cve_id):
    return conn.execute("SELECT COUNT(*) FROM advisories WHERE cve_id = ?", (cve_id,)).fetchone()[0]


def opencve(conn, cve_id):
    row = conn.execute("SELECT * FROM opencve WHERE cve_id = ?", (cve_id,)).fetchone()
    if not row:
        return None
    d = dict(row)
    d["vendors"] = [v for v in (d["vendors"] or "").split(",") if v]
    d["products"] = [p for p in (d["products"] or "").split(",") if p]
    d["url"] = f"https://app.opencve.io/cve/{cve_id}"
    return d


def lookups(conn, cve_id):
    """When each per-CVE source last checked this CVE: {source: {checked_at, found}}."""
    return {r["source"]: {"checked_at": r["checked_at"], "found": bool(r["found"])}
            for r in conn.execute("SELECT * FROM source_lookup WHERE cve_id = ?", (cve_id,))}


def everything(conn, cve_id, edition=None, advisory_limit=None):
    return {
        "weaknesses": weaknesses(conn, cve_id),
        "owasp": owasp(conn, cve_id, edition),
        "attack_patterns": attack_patterns(conn, cve_id),
        "advisories": advisories(conn, cve_id, advisory_limit),
        "advisory_total": advisory_count(conn, cve_id),
        "opencve": opencve(conn, cve_id),
        "checked": lookups(conn, cve_id),
    }
