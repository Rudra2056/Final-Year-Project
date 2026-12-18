"""Tests for API keys, the read-only REST API and the new dashboard pages."""

import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import api
import api_keys
import app as webapp
from tests.helpers import ORIGIN, make_app
import config
import db


class ApiCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "t.db"
        db.init_db(self.db_path)
        conn = db.get_connection(self.db_path)
        with conn:
            conn.execute("""INSERT INTO cves (cve_id, published, last_modified, description, cvss_score, cvss_severity)
                            VALUES ('CVE-2021-44228', '2021-12-10T00:00:00', 'x', 'Log4Shell', 10.0, 'CRITICAL')""")
            conn.execute("""INSERT INTO cve_analysis (cve_id, current_stage, s2_date, s3_reached, risk_score,
                            risk_band, explanation, analysed_at)
                            VALUES ('CVE-2021-44228', 2, '2021-12-10', 0, 95, 'CRITICAL', '[]', 'x')""")
            conn.execute("INSERT INTO kev (cve_id, date_added) VALUES ('CVE-2021-44228', '2021-12-10')")
            conn.execute("INSERT INTO cve_cwe VALUES ('CVE-2021-44228', 917, 'nvd')")
            conn.execute("INSERT INTO cwe (cwe_id, name) VALUES (917, 'Expression Language Injection')")
            conn.execute("INSERT INTO owasp_category VALUES ('2021', 'A03', 'Injection', 1347)")
            conn.execute("INSERT INTO cwe_owasp VALUES ('2021', 917, 'A03', NULL)")
            conn.execute("""INSERT INTO advisories (source, advisory_id, cve_id, ecosystem, package,
                            vulnerable_range, fixed_version, fetched_at)
                            VALUES ('ghsa', 'GHSA-jfh8-c2jp-5v3q', 'CVE-2021-44228', 'maven',
                                    'org.apache.logging.log4j:log4j-core', '>= 2.13.0, < 2.15.0', '2.15.0', 'x')""")
            conn.execute("INSERT INTO scans (id, target, started_at, status) VALUES (1, '192.168.56.101', 'x', 'done')")
        conn.close()
        self.app = make_app(self.db_path, self.tmp.name)
        self.client = self.app.test_client()
        self.key, self.row = api_keys.create("tester", self.db_path)
        api._hits.clear()

    def tearDown(self):
        self.tmp.cleanup()

    def get(self, path, key=None, **headers):
        if key:
            headers["X-API-Key"] = key
        return self.client.get(path, headers=headers)


class TestApiKeys(ApiCase):

    def test_only_a_hash_is_stored(self):
        self.assertTrue(self.key.startswith("vcx_"))
        self.assertGreaterEqual(len(self.key), 40)
        conn = db.get_connection(self.db_path)
        stored = conn.execute("SELECT prefix, key_hash FROM api_keys").fetchone()
        conn.close()
        self.assertEqual(stored["key_hash"], hashlib.sha256(self.key.encode()).hexdigest())
        self.assertNotIn(self.key, tuple(stored))
        self.assertTrue(self.key.startswith(stored["prefix"]))
        self.assertLess(len(stored["prefix"]), 12)

    def test_keys_are_unique_and_need_a_name(self):
        other, _ = api_keys.create("other", self.db_path)
        self.assertNotEqual(other, self.key)
        with self.assertRaises(ValueError):
            api_keys.create("  ", self.db_path)

    def test_verify_counts_use_and_revoke_blocks(self):
        self.assertEqual(api_keys.verify(self.key, self.db_path)["name"], "tester")
        self.assertIsNone(api_keys.verify(self.key + "x", self.db_path))
        self.assertIsNone(api_keys.verify("not-a-key", self.db_path))
        self.assertEqual(api_keys.list_keys(self.db_path)[0]["use_count"], 1)
        self.assertTrue(api_keys.revoke(self.row["id"], self.db_path))
        self.assertFalse(api_keys.revoke(self.row["id"], self.db_path))
        self.assertIsNone(api_keys.verify(self.key, self.db_path))

    def test_environment_hashes_for_hosted_servers(self):
        key = "vcx_hosted-example-key-0123456789abcdefghijklmnop"
        env = f"render:{hashlib.sha256(key.encode()).hexdigest()}, junk, bad:zz"
        self.assertEqual(len(api_keys.env_keys(env)), 1)
        who = api_keys.verify(key, self.db_path, env=env)
        self.assertEqual((who["name"], who["source"]), ("render", "environment"))


class TestApi(ApiCase):

    def test_health_needs_no_key(self):
        r = self.get("/api/v1/health")
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.get_json()["read_only"])

    def test_every_data_endpoint_needs_a_key(self):
        for path in ("/api/v1/cves", "/api/v1/cves/CVE-2021-44228", "/api/v1/owasp",
                     "/api/v1/scans", "/api/v1/scans/1", "/api/v1/sources"):
            r = self.get(path)
            self.assertEqual(r.status_code, 401, path)
            self.assertEqual(r.get_json()["error"]["code"], "invalid_key")
            self.assertEqual(self.get(path, key="vcx_wrong").status_code, 401, path)
            self.assertEqual(self.get(path, key=self.key).status_code, 200, path)

    def test_bearer_header_works_and_key_in_url_is_refused(self):
        self.assertEqual(self.get("/api/v1/cves", Authorization=f"Bearer {self.key}").status_code, 200)
        r = self.client.get(f"/api/v1/cves?api_key={self.key}")
        self.assertEqual(r.status_code, 400)

    def test_revoked_key_is_refused(self):
        api_keys.revoke(self.row["id"], self.db_path)
        self.assertEqual(self.get("/api/v1/cves", key=self.key).status_code, 401)

    def test_api_is_read_only(self):
        for method in ("post", "put", "delete", "patch"):
            r = getattr(self.client, method)("/api/v1/cves", headers={"X-API-Key": self.key})
            self.assertEqual(r.status_code, 405, method)
            self.assertEqual(r.get_json()["error"]["code"], "method_not_allowed")
        rules = [str(r) for r in self.app.url_map.iter_rules() if str(r).startswith("/api/")]
        self.assertFalse([r for r in rules if "scan" in r and ("run" in r or "start" in r)])

    def test_cve_detail_includes_the_new_sources(self):
        data = self.get("/api/v1/cves/cve-2021-44228", key=self.key).get_json()
        self.assertEqual(data["cve_id"], "CVE-2021-44228")
        self.assertIn(data["risk"]["band"], ("CRITICAL", "HIGH", "MEDIUM", "LOW"))   # recomputed live
        self.assertEqual(data["kev"]["date_added"], "2021-12-10")
        self.assertEqual(data["owasp"][0]["code"], "A03")
        self.assertEqual(data["weaknesses"][0]["name"], "Expression Language Injection")
        self.assertEqual(data["advisories"][0]["fixed_version"], "2.15.0")
        self.assertEqual(data["links"]["nvd"], "https://nvd.nist.gov/vuln/detail/CVE-2021-44228")

    def test_cve_errors_are_json(self):
        self.assertEqual(self.get("/api/v1/cves/notacve", key=self.key).status_code, 400)
        r = self.get("/api/v1/cves/CVE-1999-0001", key=self.key)
        self.assertEqual((r.status_code, r.get_json()["error"]["code"]), (404, "not_found"))
        self.assertEqual(self.get("/api/v1/nothing", key=self.key).get_json()["error"]["code"], "not_found")

    def test_list_filters_and_bounded_paging(self):
        data = self.get("/api/v1/cves?kev=1&owasp=a03&per_page=100000", key=self.key).get_json()
        self.assertEqual((data["total"], data["per_page"]), (1, config.API_MAX_PAGE_SIZE))
        self.assertEqual(self.get("/api/v1/cves?owasp=A01", key=self.key).get_json()["total"], 0)
        self.assertEqual(self.get("/api/v1/cves?page=abc", key=self.key).status_code, 200)

    def test_rate_limit(self):
        with mock.patch.object(config, "API_RATE_LIMIT_PER_MIN", 2):
            codes = [self.get("/api/v1/scans", key=self.key).status_code for _ in range(3)]
        self.assertEqual(codes, [200, 200, 429])

    def test_sources_never_expose_secret_values(self):
        with mock.patch.object(config, "OPENCVE_TOKEN", "opc_org.secret.value"):
            body = self.get("/api/v1/sources", key=self.key).get_data(as_text=True)
        self.assertNotIn("opc_org.secret.value", body)


class TestPages(ApiCase):
    """Dashboard pages need a signed-in user (the API itself uses keys)."""

    def setUp(self):
        super().setUp()
        self.app.extensions["vcx_users"].create("tester", "correct horse", "analyst")
        self.client.post("/login", data={"username": "tester", "password": "correct horse"},
                         headers={"Origin": ORIGIN})

    def test_new_pages_render(self):
        for path in ("/owasp", "/owasp?edition=2025", "/owasp?edition=bogus"):
            self.assertEqual(self.client.get(path).status_code, 200, path)

    def test_removed_pages_are_gone(self):
        # Data sources and API access pages were dropped; the JSON API stays.
        for path in ("/sources", "/api-access"):
            self.assertEqual(self.client.get(path).status_code, 404, path)
        html = self.client.get("/owasp").get_data(as_text=True)
        self.assertNotIn("Data sources", html)
        self.assertNotIn("API access", html)
        self.assertEqual(self.get("/api/v1/sources", key=self.key).status_code, 200)

    def test_pages_offer_no_key_or_scan_forms(self):
        for path in ("/owasp",):
            html = self.client.get(path).get_data(as_text=True).lower()
            # Only the page body counts: the shared top bar has the search box
            # and the sign-out button, neither of which touches keys or scans.
            body = html.split('<main class="main">')[-1]
            self.assertNotIn("<form", body, path)

    def test_cve_page_shows_owasp_cwe_and_fix(self):
        html = self.client.get("/cve/CVE-2021-44228").get_data(as_text=True)
        for text in ("OWASP A03:2021", "CWE-917", "Expression Language Injection", "2.15.0", "GHSA-jfh8-c2jp-5v3q"):
            self.assertIn(text, html)

    def test_intelligence_owasp_filter(self):
        html = self.client.get("/cves?owasp=A03").get_data(as_text=True)
        self.assertIn("OWASP A03:2021 Injection", html)
        self.assertIn("CVE-2021-44228", html)
        self.assertIn("0 matching", self.client.get("/cves?owasp=A03&band=LOW").get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()
