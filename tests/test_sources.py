"""Tests for the multi-source collector: MITRE CWE/CAPEC + OWASP, GitHub, OSV, OpenCVE.

No test touches the network: HTTP is replaced by a fake session, and the MITRE
parsers read small XML fixtures written in the same format as MITRE's files.
"""

import io
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

import collector
import config
import cve_info
import db
import ghsa_client
import mitre_client
import nvd_client
import opencve_client
import osv_client
import owasp
import source_util

CWE_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-8" Name="CWE" Version="5.1" Date="2026-12-16">
 <Weaknesses>
  <Weakness ID="74" Name="Injection" Abstraction="Class" Structure="Simple" Status="Incomplete">
   <Description>Injection of data into a downstream component.</Description>
  </Weakness>
  <Weakness ID="89" Name="SQL Injection" Abstraction="Base" Structure="Simple" Status="Stable">
   <Description>SQL built from input.</Description>
   <Related_Weaknesses><Related_Weakness Nature="ChildOf" CWE_ID="943" View_ID="1000" Ordinal="Primary"/></Related_Weaknesses>
   <Likelihood_Of_Exploit>High</Likelihood_Of_Exploit>
   <Related_Attack_Patterns><Related_Attack_Pattern CAPEC_ID="66"/><Related_Attack_Pattern CAPEC_ID="7"/></Related_Attack_Patterns>
  </Weakness>
  <Weakness ID="943" Name="Improper Neutralization in Data Query Logic" Abstraction="Class" Structure="Simple" Status="Incomplete">
   <Description>Query logic.</Description>
   <Related_Weaknesses><Related_Weakness Nature="ChildOf" CWE_ID="74" View_ID="1000" Ordinal="Primary"/></Related_Weaknesses>
  </Weakness>
  <Weakness ID="564" Name="SQL Injection: Hibernate" Abstraction="Variant" Structure="Simple" Status="Incomplete">
   <Description>Hibernate.</Description>
   <Related_Weaknesses>
    <Related_Weakness Nature="ChildOf" CWE_ID="89" View_ID="1000" Ordinal="Primary"/>
    <Related_Weakness Nature="ChildOf" CWE_ID="74" View_ID="699" Ordinal="Primary"/>
   </Related_Weaknesses>
  </Weakness>
  <Weakness ID="121" Name="Stack-based Buffer Overflow" Abstraction="Variant" Structure="Simple" Status="Draft">
   <Description>Overflow.</Description>
  </Weakness>
 </Weaknesses>
 <Groupings>
  <Grouping ID="1347" Name="OWASP Top Ten 2021 Category A03:2021 - Injection" Status="Incomplete">
   <Summary>Injection category.</Summary>
   <Relationships><Has_Member CWE_ID="74" View_ID="1344"/><Has_Member CWE_ID="89" View_ID="1344"/></Relationships>
  </Grouping>
  <Grouping ID="1440" Name="OWASP Top Ten 2025 Category A05:2025 - Injection" Status="Incomplete">
   <Summary>Injection 2025.</Summary>
   <Relationships><Has_Member CWE_ID="89" View_ID="1450"/></Relationships>
  </Grouping>
  <Grouping ID="9999" Name="Some Other Grouping" Status="Draft"><Summary>x</Summary></Grouping>
 </Groupings>
 <Views>
  <View ID="1344" Name="Weaknesses in OWASP Top Ten (2021)" Type="Graph" Status="Incomplete">
   <Members><Has_Member CWE_ID="1347" View_ID="1344"/></Members>
  </View>
  <View ID="1450" Name="Weaknesses in OWASP Top Ten RC1 (2025)" Type="Graph" Status="Incomplete">
   <Members><Has_Member CWE_ID="1440" View_ID="1450"/><Has_Member CWE_ID="9999" View_ID="1450"/></Members>
  </View>
 </Views>
</Weakness_Catalog>
"""

CAPEC_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<Attack_Pattern_Catalog xmlns="http://capec.mitre.org/capec-3" Name="CAPEC" Version="3.9">
 <Attack_Patterns>
  <Attack_Pattern ID="66" Name="SQL Injection" Abstraction="Standard" Status="Draft">
   <Description>Inject SQL.</Description>
   <Likelihood_Of_Attack>High</Likelihood_Of_Attack>
   <Typical_Severity>High</Typical_Severity>
   <Related_Weaknesses><Related_Weakness CWE_ID="89"/><Related_Weakness CWE_ID="1286"/></Related_Weaknesses>
  </Attack_Pattern>
  <Attack_Pattern ID="7" Name="Blind SQL Injection" Abstraction="Detailed" Status="Draft">
   <Description>Blind.</Description>
   <Typical_Severity>High</Typical_Severity>
   <Related_Weaknesses><Related_Weakness CWE_ID="89"/></Related_Weaknesses>
  </Attack_Pattern>
  <Attack_Pattern ID="5" Name="Old pattern" Abstraction="Detailed" Status="Deprecated">
   <Description>Gone.</Description>
  </Attack_Pattern>
 </Attack_Patterns>
</Attack_Pattern_Catalog>
"""

GHSA_RESPONSE = [{
    "ghsa_id": "GHSA-jfh8-c2jp-5v3q", "cve_id": "CVE-2021-44228", "severity": "critical",
    "html_url": "https://github.com/advisories/GHSA-jfh8-c2jp-5v3q",
    "published_at": "2021-12-10T00:40:56Z", "withdrawn_at": None,
    "cwes": [{"cwe_id": "CWE-20", "name": "Improper Input Validation"},
             {"cwe_id": "CWE-502", "name": "Deserialization"}],
    "vulnerabilities": [
        {"package": {"ecosystem": "maven", "name": "org.apache.logging.log4j:log4j-core"},
         "vulnerable_version_range": ">= 2.13.0, < 2.15.0", "first_patched_version": "2.15.0"},
        {"package": {"ecosystem": "maven", "name": "org.ops4j.pax.logging:pax-logging-log4j2"},
         "vulnerable_version_range": "<= 1.11.9", "first_patched_version": None},
    ],
}, {
    "ghsa_id": "GHSA-withdrawn", "cve_id": "CVE-2021-44228", "withdrawn_at": "2022-01-01T00:00:00Z",
    "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "x"}, "first_patched_version": "1"}],
}]

OSV_RESPONSE = {
    "id": "CVE-2021-44228", "published": "2021-12-10T10:15:09Z",
    "affected": [
        {"ranges": [{"type": "GIT", "repo": "https://github.com/apache/logging-log4j2",
                     "events": [{"introduced": "0"}, {"fixed": "c77b3cb39312b83b053d23a2158b99ac7de44dd3"}]}]},
        {"package": {"ecosystem": "PyPI", "name": "example"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"fixed": "1.4.2"}]}]},
    ],
    "database_specific": {"unresolved_ranges": [
        {"vendor_product": "apple:xcode", "cpes": ["cpe:2.3:a:apple:xcode:*"],
         "extracted_events": [{"source": "CPE_RANGE", "range": [{"fixed": "13.3"}]}]},
    ]},
}

OPENCVE_DETAIL = {
    "cve_id": "CVE-2021-44228", "title": "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP",
    "created_at": "2021-12-10T10:15:00Z", "updated_at": "2025-10-27T17:00:00Z",
    "description": "x", "metrics": {}, "weaknesses": ["CWE-20", "CWE-917", "NVD-CWE-noinfo"],
    "vendors": ["apache", "apache$PRODUCT$log4j", "cisco$PRODUCT$webex"],
}


class FakeResponse:
    def __init__(self, status=200, payload=None, content=None, headers=None):
        self.status_code = status
        self._payload = payload
        self.content = content if content is not None else b""
        self.headers = headers or {}

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


class FakeSession:
    """Returns queued responses by URL substring and records every request."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def get(self, url, params=None, headers=None, timeout=None):
        self.calls.append({"url": url, "params": params, "headers": headers or {}})
        for fragment, response in self.routes.items():
            if fragment in url:
                return response(url, params) if callable(response) else response
        return FakeResponse(404)


def zipped(data, name="cwec_v5.1.xml"):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(name, data)
    return buf.getvalue()


class DbCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "t.db"
        db.init_db(self.db_path)
        self.conn = db.get_connection(self.db_path)
        with self.conn:
            for cve, score in (("CVE-2021-44228", 100.0), ("CVE-2020-0001", 50.0)):
                self.conn.execute("""INSERT INTO cves (cve_id, published, last_modified, cvss_score)
                                     VALUES (?, '2021-12-10T00:00:00', 'x', 10.0)""", (cve,))
                self.conn.execute("""INSERT INTO cve_analysis (cve_id, current_stage, s3_reached, risk_score,
                                     risk_band, explanation, analysed_at)
                                     VALUES (?, 0, 0, ?, 'CRITICAL', '[]', 'x')""", (cve, score))
        self.sleep = mock.patch("time.sleep")
        self.sleep.start()

    def tearDown(self):
        self.sleep.stop()
        self.conn.close()
        self.tmp.cleanup()


class TestMitre(DbCase):

    def test_parse_cwe_reads_weaknesses_parents_and_capec_links(self):
        data = mitre_client.parse_cwe(zipped(CWE_XML))
        self.assertEqual(data["version"], "5.1")
        names = {w["cwe_id"]: w["name"] for w in data["weaknesses"]}
        self.assertEqual(names[89], "SQL Injection")
        self.assertEqual(names[1347], "OWASP Top Ten 2021 Category A03:2021 - Injection")  # grouping kept
        self.assertIn((89, 943), data["parents"])
        self.assertNotIn((564, 74), data["parents"])        # only the research view (1000) counts
        self.assertIn((89, 66), data["cwe_capec"])

    def test_owasp_categories_come_from_the_mitre_views(self):
        data = mitre_client.parse_cwe(CWE_XML)
        cat = data["owasp"]["2021"][0]
        self.assertEqual((cat["code"], cat["name"], cat["members"]), ("A03", "Injection", [74, 89]))
        self.assertEqual([c["code"] for c in data["owasp"]["2025"]], ["A05"])   # non-OWASP grouping ignored

    def test_closure_maps_children_through_the_nearest_listed_parent(self):
        result = mitre_client.owasp_closure({"A03": [74, 89]}, [(89, 943), (943, 74), (564, 89)],
                                            {74, 89, 943, 564, 121})
        self.assertIsNone(result[(89, "A03")])            # listed directly
        self.assertEqual(result[(943, "A03")], 74)         # parent listed
        self.assertEqual(result[(564, "A03")], 89)         # nearest listed ancestor wins
        self.assertNotIn((121, "A03"), result)             # buffer overflow: no OWASP category

    def test_parse_capec_skips_deprecated(self):
        data = mitre_client.parse_capec(CAPEC_XML)
        self.assertEqual(sorted(p["capec_id"] for p in data["patterns"]), [7, 66])
        sql = next(p for p in data["patterns"] if p["capec_id"] == 66)
        self.assertEqual((sql["severity"], sql["likelihood"]), ("High", "High"))

    def test_rejects_entity_declarations_and_bad_xml(self):
        evil = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><Weakness_Catalog/>'
        with self.assertRaises(source_util.SourceError):
            mitre_client.parse_cwe(evil)
        with self.assertRaises(source_util.SourceError):
            mitre_client.parse_cwe(b"<not closed")

    def test_sync_stores_catalogues_and_links_cves_to_owasp(self):
        with self.conn:
            self.conn.execute("INSERT INTO cve_cwe VALUES ('CVE-2021-44228', 564, 'nvd')")
        session = FakeSession({"cwec_latest": FakeResponse(content=zipped(CWE_XML)),
                               "capec_latest": FakeResponse(content=CAPEC_XML)})
        result = mitre_client.sync(self.db_path, session)
        self.assertEqual(result["status"], "ok")
        cats = owasp.categories("2021", self.db_path)
        self.assertEqual((cats[0]["code"], cats[0]["total"], cats[0]["direct"]), ("A03", 1, 0))
        hits = owasp.for_cve("CVE-2021-44228", self.db_path)
        self.assertEqual((hits[0]["code"], hits[0]["via_cwe"]), ("A03", 89))
        patterns = cve_info.attack_patterns(self.conn, "CVE-2021-44228")
        self.assertEqual(patterns, [])                    # CAPEC links are to CWE-89, not 564
        with self.conn:
            self.conn.execute("INSERT INTO cve_cwe VALUES ('CVE-2021-44228', 89, 'kev')")
        self.assertEqual({p["capec_id"] for p in cve_info.attack_patterns(self.conn, "CVE-2021-44228")}, {7, 66})


class TestCweCapture(DbCase):

    def test_nvd_parse_keeps_real_cwes_only(self):
        cve = {"weaknesses": [{"description": [{"lang": "en", "value": "CWE-89"},
                                               {"lang": "en", "value": "NVD-CWE-Other"}]},
                              {"description": [{"lang": "en", "value": "CWE-79"}, {"value": "CWE-89"}]}]}
        self.assertEqual(nvd_client.parse_cwes(cve), [79, 89])
        self.assertEqual(nvd_client.parse_cwes({}), [])

    def test_save_cves_replaces_nvd_links_but_keeps_other_sources(self):
        with self.conn:
            self.conn.execute("INSERT INTO cve_cwe VALUES ('CVE-2020-0001', 20, 'nvd')")
            self.conn.execute("INSERT INTO cve_cwe VALUES ('CVE-2020-0001', 502, 'ghsa')")
        row = {"cve_id": "CVE-2020-0001", "published": "p", "last_modified": "m", "description": "d",
               "cvss_score": None, "cvss_severity": None, "cvss_vector": None, "cwe_ids": [79]}
        nvd_client.save_cves(self.conn, [row])
        links = set(self.conn.execute("SELECT cwe_id, source FROM cve_cwe WHERE cve_id = 'CVE-2020-0001'"))
        self.assertEqual({tuple(r) for r in links}, {(79, "nvd"), (502, "ghsa")})

    def test_kev_cwes_are_linked(self):
        with self.conn:
            self.conn.execute("INSERT INTO kev (cve_id, date_added, cwes) VALUES ('CVE-2021-44228', '2021-12-10', 'CWE-20, CWE-917,NVD-CWE-noinfo')")
        self.assertEqual(owasp.link_kev_cwes(self.db_path), 2)
        self.assertEqual(owasp.link_kev_cwes(self.db_path), 2)      # re-run replaces, no duplicates
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM cve_cwe WHERE source='kev'").fetchone()[0], 2)


class TestGithub(DbCase):

    def test_parse_skips_withdrawn_and_keeps_missing_fix_as_null(self):
        rows, cwes = ghsa_client.parse(GHSA_RESPONSE)
        self.assertEqual(cwes, [20, 502])
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["fixed_version"], "2.15.0")
        self.assertIsNone(rows[1]["fixed_version"])

    def test_sync_stores_rows_sends_token_and_skips_recent_lookups(self):
        session = FakeSession({"api.github.com": FakeResponse(payload=GHSA_RESPONSE,
                                                               headers={"X-RateLimit-Remaining": "59"})})
        result = ghsa_client.sync(["CVE-2021-44228"], self.db_path, session, token="tok")
        self.assertEqual(result["records"], 2)
        self.assertEqual(session.calls[0]["params"]["cve_id"], "CVE-2021-44228")
        self.assertEqual(session.calls[0]["headers"]["Authorization"], "Bearer tok")
        fixed = self.conn.execute("SELECT fixed_version FROM advisories WHERE package LIKE '%log4j-core'").fetchone()[0]
        self.assertEqual(fixed, "2.15.0")
        ghsa_client.sync(["CVE-2021-44228"], self.db_path, session, token="tok")
        self.assertEqual(len(session.calls), 1)          # asked recently: not asked again

    def test_rate_limit_stops_cleanly_as_partial(self):
        limited = FakeResponse(403, headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1700000000"})
        session = FakeSession({"api.github.com": limited})
        result = ghsa_client.sync(["CVE-2021-44228", "CVE-2020-0001"], self.db_path, session, token="")
        self.assertEqual(result["status"], "partial")
        self.assertIn("rate limit", result["message"])
        self.assertEqual(len(session.calls), 1)


class TestOsv(DbCase):

    def test_parse_packages_git_fixes_and_cpe_ranges(self):
        rows = osv_client.parse(OSV_RESPONSE)
        by_eco = {r["ecosystem"]: r for r in rows}
        self.assertEqual(by_eco["PyPI"]["vulnerable_range"], ">= 1.0, < 1.4.2")
        self.assertEqual(by_eco["PyPI"]["fixed_version"], "1.4.2")
        self.assertEqual(by_eco["GIT"]["fixed_version"], "c77b3cb39312")
        self.assertEqual((by_eco["CPE"]["package"], by_eco["CPE"]["fixed_version"]), ("apple:xcode", "13.3"))

    def test_404_is_recorded_as_checked_with_nothing_found(self):
        session = FakeSession({"api.osv.dev": FakeResponse(404)})
        result = osv_client.sync(["CVE-2020-0001"], self.db_path, session, delay=0)
        self.assertEqual(result["records"], 0)
        found = self.conn.execute("SELECT found FROM source_lookup WHERE source='osv'").fetchone()[0]
        self.assertEqual(found, 0)

    def test_complete_run_reports_ok_and_limit_reports_what_is_left(self):
        session = FakeSession({"api.osv.dev": FakeResponse(404)})
        ids = ["CVE-2021-44228", "CVE-2020-0001"]
        self.assertIn("1 CVEs still to check",
                      osv_client.sync(ids, self.db_path, session, limit=1, delay=0, refresh_days=0)["message"])
        result = osv_client.sync(ids, self.db_path, session, delay=0, refresh_days=0)
        self.assertEqual(result["status"], "ok")
        self.assertNotIn("still to check", result["message"])

    def test_server_errors_are_retried(self):
        replies = iter([FakeResponse(503), FakeResponse(payload=OSV_RESPONSE)])
        session = FakeSession({"api.osv.dev": lambda url, params: next(replies)})
        self.assertEqual(len(osv_client.fetch("CVE-2021-44228", session)), 3)


class TestOpenCve(DbCase):

    def test_without_a_token_the_source_is_skipped_not_faked(self):
        session = FakeSession({})
        result = opencve_client.sync(["CVE-2021-44228"], self.db_path, session, token="")
        self.assertEqual(result["status"], "skipped")
        self.assertEqual(session.calls, [])

    def test_parse_vendor_products_and_cwes(self):
        rec = opencve_client.parse(OPENCVE_DETAIL, changes=12)
        self.assertEqual(rec["vendors"], "apache,cisco")
        self.assertEqual(rec["products"], "apache:log4j,cisco:webex")
        self.assertEqual(rec["cwe_ids"], [20, 917])

    def test_sync_uses_bearer_token_and_stores_record(self):
        session = FakeSession({"/changes": FakeResponse(payload={"count": 12, "results": []}),
                               "/cves/CVE-2021-44228": FakeResponse(payload=OPENCVE_DETAIL)})
        result = opencve_client.sync(["CVE-2021-44228"], self.db_path, session, token="opc_org.a.b", delay=0)
        self.assertEqual(result["records"], 1)
        self.assertEqual(session.calls[0]["headers"]["Authorization"], "Bearer opc_org.a.b")
        info = cve_info.opencve(self.conn, "CVE-2021-44228")
        self.assertEqual((info["changes"], info["vendors"]), (12, ["apache", "cisco"]))

    def test_rejected_token_is_reported_as_error(self):
        session = FakeSession({"app.opencve.io": FakeResponse(401)})
        result = opencve_client.sync(["CVE-2021-44228"], self.db_path, session, token="bad", delay=0)
        self.assertEqual(result["status"], "error")


class TestCollector(DbCase):

    def test_one_failing_source_does_not_stop_the_others(self):
        def boom(db_path, **_):
            raise RuntimeError("feed down")
        runners = {"kev": boom, "risk": lambda db_path, **_: {"status": "ok", "records": 2, "message": "fine"}}
        results = collector.run({"kev", "risk"}, self.db_path, runners=runners, echo=None)
        self.assertEqual(results["kev"]["status"], "error")
        self.assertEqual(results["risk"]["status"], "ok")
        status = {s["source"]: s["last"] for s in collector.status(self.db_path)}
        self.assertIn("feed down", status["kev"]["message"])
        self.assertIsNone(status["nvd"])

    def test_target_cves_puts_scan_matches_first(self):
        with self.conn:
            self.conn.execute("INSERT INTO scans (id, target, started_at, status) VALUES (1, '192.168.56.101', 'x', 'done')")
            self.conn.execute("""INSERT INTO correlations (scan_id, host, port, cve_id, method, confidence)
                                 VALUES (1, '192.168.56.101', 21, 'CVE-2020-0001', 'cpe', 'possible')""")
        self.assertEqual(source_util.target_cves(self.db_path), ["CVE-2020-0001", "CVE-2021-44228"])

    def test_standalone_run_is_recorded(self):
        with source_util.tracked("nvd", self.db_path) as result:
            result.update(records=7, message="7 CVEs published 2026-12-01 to 2026-12-08")
        last = {s["source"]: s["last"] for s in collector.status(self.db_path)}["nvd"]
        self.assertEqual((last["status"], last["records"]), ("ok", 7))

    def test_standalone_failure_is_recorded_and_still_raised(self):
        with self.assertRaises(RuntimeError):
            with source_util.tracked("kev", self.db_path):
                raise RuntimeError("HTTP 503")
        last = {s["source"]: s["last"] for s in collector.status(self.db_path)}["kev"]
        self.assertEqual(last["status"], "error")
        self.assertIn("HTTP 503", last["message"])

    def test_status_write_problem_never_breaks_the_command(self):
        with mock.patch.object(source_util, "record_status", side_effect=OSError("read-only")):
            with source_util.tracked("risk", self.db_path) as result:
                result.update(records=1)
        self.assertEqual(result["status"], "ok")

    def test_kev_command_records_its_run(self):
        import kev_client
        with mock.patch.object(kev_client, "sync", return_value=("2026.12.17", 1852)), \
             mock.patch.object(source_util, "record_status") as rec, \
             mock.patch("builtins.print"):
            kev_client.main()
        source, result = rec.call_args[0][1], rec.call_args[0][2]
        self.assertEqual((source, result["records"]), ("kev", 1852))
        self.assertIn("2026.12.17", result["message"])

    def test_credentials_report_only_yes_or_no(self):
        with mock.patch.object(config, "GITHUB_TOKEN", "secret-value"):
            creds = collector.credentials()
        self.assertIs(creds["GITHUB_TOKEN"], True)
        self.assertNotIn("secret-value", repr(creds))


if __name__ == "__main__":
    unittest.main()
