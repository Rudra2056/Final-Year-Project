"""MITRE CWE and CAPEC, and the official OWASP Top 10 mapping.

Downloads the CWE catalogue and the CAPEC attack-pattern catalogue from MITRE and
stores:
  - cwe          weakness names (and MITRE "groupings", which NVD sometimes uses)
  - cwe_parent   "ChildOf" links in MITRE's research view (view 1000)
  - capec        attack patterns, and cwe_capec: which weaknesses each one exploits
  - owasp_category / cwe_owasp  the OWASP Top 10 categories, read from MITRE's own
                 OWASP views (config.OWASP_VIEWS), so nothing is typed in by hand.

A CWE that OWASP does not list directly is mapped through its nearest parent that
OWASP does list, and that parent is recorded (via_cwe), so the dashboard can say
"via CWE-xx" instead of presenting it as an official mapping.

Usage:
    python mitre_client.py            # download and store everything
"""

import io
import re
import xml.etree.ElementTree as ET
import zipfile

import config
import db
from source_util import SourceError, http_get, tracked

OWASP_NAME = re.compile(r"Category (A\d{2}):\d{4} - (.+)$")


def _xml_bytes(raw):
    """The XML document inside a download (MITRE ships CWE as a zip)."""
    if raw[:2] == b"PK":
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as z:
                names = [n for n in z.namelist() if n.endswith(".xml")]
                if not names:
                    raise SourceError("zip has no XML file")
                raw = z.read(names[0])
        except zipfile.BadZipFile as exc:
            raise SourceError(f"bad zip: {exc}")
    # The MITRE files declare no entities; refuse any that do (XML entity attacks).
    if b"<!ENTITY" in raw[:4096]:
        raise SourceError("refusing XML that declares entities")
    return raw


def _root(raw):
    try:
        root = ET.fromstring(_xml_bytes(raw))
    except ET.ParseError as exc:
        raise SourceError(f"invalid XML: {exc}")
    ns = root.tag.split("}")[0] + "}" if root.tag.startswith("{") else ""
    return root, ns


def _text(el, path, ns):
    found = el.find(ns + path)
    if found is None:
        return None
    text = " ".join("".join(found.itertext()).split())
    return text or None


def parse_cwe(raw, owasp_views=None):
    """Parse the CWE catalogue. Returns a dict of lists ready to store."""
    owasp_views = config.OWASP_VIEWS if owasp_views is None else owasp_views
    root, ns = _root(raw)
    weaknesses, parents, links = [], set(), set()

    for w in root.iter(ns + "Weakness"):
        cwe_id = int(w.get("ID"))
        weaknesses.append({
            "cwe_id": cwe_id, "name": w.get("Name"), "abstraction": w.get("Abstraction"),
            "status": w.get("Status"), "likelihood": _text(w, "Likelihood_Of_Exploit", ns),
            "description": _text(w, "Description", ns),
        })
        for rel in w.iter(ns + "Related_Weakness"):
            if rel.get("Nature") == "ChildOf" and rel.get("View_ID") == "1000":
                parents.add((cwe_id, int(rel.get("CWE_ID"))))
        for rap in w.iter(ns + "Related_Attack_Pattern"):
            links.add((cwe_id, int(rap.get("CAPEC_ID"))))

    groupings = {}
    for g in root.iter(ns + "Grouping"):
        gid = int(g.get("ID"))
        groupings[gid] = g
        weaknesses.append({
            "cwe_id": gid, "name": g.get("Name"), "abstraction": "Grouping",
            "status": g.get("Status"), "likelihood": None, "description": _text(g, "Summary", ns),
        })

    owasp = {}
    views = {int(v.get("ID")): v for v in root.iter(ns + "View")}
    for edition, view_id in owasp_views.items():
        view = views.get(view_id)
        if view is None:
            continue
        cats = []
        for member in view.iter(ns + "Has_Member"):
            gid = int(member.get("CWE_ID"))
            grouping = groupings.get(gid)
            if grouping is None:
                continue
            match = OWASP_NAME.search(grouping.get("Name") or "")
            if not match:
                continue
            members = sorted({int(m.get("CWE_ID")) for m in grouping.iter(ns + "Has_Member")})
            cats.append({"code": match.group(1), "name": match.group(2).strip(),
                         "mitre_id": gid, "members": members})
        if cats:
            owasp[edition] = sorted(cats, key=lambda c: c["code"])

    if not weaknesses:
        raise SourceError("CWE file contained no weaknesses")
    return {"version": root.get("Version"), "date": root.get("Date"),
            "weaknesses": weaknesses, "parents": sorted(parents),
            "cwe_capec": sorted(links), "owasp": owasp}


def parse_capec(raw):
    """Parse the CAPEC catalogue. Deprecated and obsolete patterns are skipped."""
    root, ns = _root(raw)
    patterns, links = [], set()
    for ap in root.iter(ns + "Attack_Pattern"):
        if ap.get("Status") in ("Deprecated", "Obsolete"):
            continue
        capec_id = int(ap.get("ID"))
        patterns.append({
            "capec_id": capec_id, "name": ap.get("Name"), "abstraction": ap.get("Abstraction"),
            "status": ap.get("Status"), "severity": _text(ap, "Typical_Severity", ns),
            "likelihood": _text(ap, "Likelihood_Of_Attack", ns),
            "description": _text(ap, "Description", ns),
        })
        for rw in ap.iter(ns + "Related_Weakness"):
            links.add((int(rw.get("CWE_ID")), capec_id))
    if not patterns:
        raise SourceError("CAPEC file contained no attack patterns")
    return {"version": root.get("Version"), "patterns": patterns, "cwe_capec": sorted(links)}


def owasp_closure(members_by_code, parents, all_cwes, depth=None):
    """Map every CWE to OWASP categories: directly if listed, otherwise through the
    nearest listed ancestor. Returns {(cwe_id, code): via_cwe or None}."""
    depth = config.OWASP_PARENT_DEPTH if depth is None else depth
    direct = {}
    for code, members in members_by_code.items():
        for m in members:
            direct.setdefault(m, set()).add(code)
    up = {}
    for child, parent in parents:
        up.setdefault(child, set()).add(parent)

    result = {}
    for cwe in all_cwes:
        if cwe in direct:
            for code in direct[cwe]:
                result[(cwe, code)] = None
            continue
        level, seen = {cwe}, {cwe}
        for _ in range(depth):
            level = {p for c in level for p in up.get(c, ())} - seen
            if not level:
                break
            seen |= level
            hits = [(p, code) for p in sorted(level) for code in direct.get(p, ())]
            if hits:
                for parent, code in hits:
                    result.setdefault((cwe, code), parent)
                break
    return result


def store(conn, cwe_data, capec_data):
    """Replace the catalogue tables in one transaction. Returns row counts."""
    with conn:
        conn.execute("DELETE FROM cwe")
        conn.executemany(
            """INSERT OR REPLACE INTO cwe (cwe_id, name, abstraction, status, likelihood, description)
               VALUES (:cwe_id, :name, :abstraction, :status, :likelihood, :description)""",
            cwe_data["weaknesses"])
        conn.execute("DELETE FROM cwe_parent")
        conn.executemany("INSERT OR IGNORE INTO cwe_parent (cwe_id, parent_id) VALUES (?, ?)",
                         cwe_data["parents"])
        conn.execute("DELETE FROM capec")
        conn.executemany(
            """INSERT OR REPLACE INTO capec (capec_id, name, abstraction, status, severity, likelihood, description)
               VALUES (:capec_id, :name, :abstraction, :status, :severity, :likelihood, :description)""",
            capec_data["patterns"])
        active = {p["capec_id"] for p in capec_data["patterns"]}
        links = {l for l in set(cwe_data["cwe_capec"]) | set(capec_data["cwe_capec"]) if l[1] in active}
        conn.execute("DELETE FROM cwe_capec")
        conn.executemany("INSERT OR IGNORE INTO cwe_capec (cwe_id, capec_id) VALUES (?, ?)", sorted(links))

        conn.execute("DELETE FROM owasp_category")
        conn.execute("DELETE FROM cwe_owasp")
        all_cwes = {w["cwe_id"] for w in cwe_data["weaknesses"]}
        all_cwes |= {r[0] for r in conn.execute("SELECT DISTINCT cwe_id FROM cve_cwe")}
        mapped = 0
        for edition, cats in cwe_data["owasp"].items():
            conn.executemany(
                "INSERT INTO owasp_category (edition, code, name, mitre_id) VALUES (?, ?, ?, ?)",
                [(edition, c["code"], c["name"], c["mitre_id"]) for c in cats])
            closure = owasp_closure({c["code"]: c["members"] for c in cats},
                                    cwe_data["parents"], all_cwes)
            conn.executemany(
                "INSERT INTO cwe_owasp (edition, cwe_id, code, via_cwe) VALUES (?, ?, ?, ?)",
                [(edition, cwe, code, via) for (cwe, code), via in closure.items()])
            mapped += len(closure)
    return {"cwe": len(cwe_data["weaknesses"]), "capec": len(capec_data["patterns"]),
            "cwe_capec": len(links), "owasp_mappings": mapped,
            "owasp_editions": sorted(cwe_data["owasp"])}


def sync(db_path=None, session=None):
    """Download both catalogues and store them. Returns a result dict for the collector."""
    cwe_data = parse_cwe(http_get(config.MITRE_CWE_URL, session).content)
    capec_data = parse_capec(http_get(config.MITRE_CAPEC_URL, session).content)
    db.init_db(db_path)
    conn = db.get_connection(db_path)
    try:
        counts = store(conn, cwe_data, capec_data)
    finally:
        conn.close()
    records = counts["cwe"] + counts["capec"]
    return {"status": "ok", "records": records,
            "message": (f"CWE v{cwe_data['version']}: {counts['cwe']} entries, CAPEC "
                        f"v{capec_data['version']}: {counts['capec']} patterns, "
                        f"OWASP editions {', '.join(counts['owasp_editions'])}")}


if __name__ == "__main__":
    with tracked("mitre") as status:
        status.update(sync())
    print(status["message"])
