"""Tests for the Flask web interface, using a small temporary database."""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

import app as webapp
from tests.helpers import signed_in_client
import db
import risk

HOST = "192.168.56.101"


class TestWebApp(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db_path = Path(cls.tmp.name) / "test.db"
        db.init_db(cls.db_path)
        conn = db.get_connection(cls.db_path)
        with conn:
            conn.execute("""INSERT INTO cves (cve_id, published, last_modified, description, cvss_score, cvss_severity)
                            VALUES ('CVE-2011-2523', '2011-07-03T00:00:00.000', 'x',
                                    'vsftpd 2.3.4 backdoor <script>alert(1)</script>', 9.8, 'CRITICAL')""")
            conn.execute("""INSERT INTO cves (cve_id, published, last_modified, description, cvss_score)
                            VALUES ('CVE-2024-0001', '2024-01-01T00:00:00.000', 'x', 'minor bug', 3.1)""")
            conn.execute("INSERT INTO epss (cve_id, epss, percentile) VALUES ('CVE-2011-2523', 0.97, 0.999)")
            conn.execute("""INSERT INTO exploits (cve_id, source, ref, title, published, verified, url)
                            VALUES ('CVE-2011-2523', 'exploitdb', '17491', 'vsftpd backdoor', '2011-07-05', 1,
                                    'https://www.exploit-db.com/exploits/17491')""")
            conn.execute("INSERT INTO scans (id, target, started_at, status) VALUES (1, ?, 'x', 'done')", (HOST,))
            conn.execute("""INSERT INTO services (scan_id, host, port, protocol, state, service, product, version, cpe)
                            VALUES (1, ?, 21, 'tcp', 'open', 'ftp', 'vsftpd', '2.3.4', 'cpe:/a:vsftpd:vsftpd:2.3.4')""",
                         (HOST,))
            conn.execute("""INSERT INTO findings (scan_id, tool, check_id, name, severity, host, port, matched_at,
                                                  cve_ids, found_at)
                            VALUES (1, 'nuclei', 'CVE-2011-2523', 'vsftpd backdoor', 'critical', ?, 21, ?,
                                    'CVE-2011-2523', 'x')""", (HOST, f"{HOST}:21"))
            conn.execute("""INSERT INTO correlations (scan_id, host, port, cve_id, method, confidence, evidence)
                            VALUES (1, ?, 21, 'CVE-2011-2523', 'nuclei', 'confirmed', 'CVE-2011-2523')""", (HOST,))
        conn.close()
        risk.rebuild(cls.db_path)
        cls.client = signed_in_client(cls.db_path, tmpdir=cls.tmp.name)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def get(self, url, status=200):
        response = self.client.get(url)
        self.assertEqual(response.status_code, status, url)
        return response.get_data(as_text=True)

    def test_dashboard(self):
        html = self.get("/")
        self.assertIn("CVE-2011-2523", html)   # top risk list
        self.assertIn("CRITICAL", html)

    def test_cve_list_and_filters(self):
        self.assertIn("CVE-2024-0001", self.get("/cves"))
        critical = self.get("/cves?band=CRITICAL")
        self.assertIn("CVE-2011-2523", critical)
        self.assertNotIn("CVE-2024-0001", critical)
        self.assertNotIn("CVE-2024-0001", self.get("/cves?exploit=1"))
        self.assertIn("CVE-2024-0001", self.get("/cves?q=minor"))

    def test_cve_list_links_each_row_to_nvd(self):
        html = self.get("/cves")
        self.assertIn('href="https://nvd.nist.gov/vuln/detail/CVE-2011-2523"', html)
        self.assertIn('rel="noopener noreferrer"', html)
        # The CVE id itself still opens VulnChronix's own detail page.
        self.assertIn('href="/cve/CVE-2011-2523"', html)

    def test_bad_query_values_do_not_crash(self):
        self.get("/cves?page=abc")
        self.get("/cves?page=-5")
        self.get("/cves?band=NOPE")
        self.get("/cves?q=%27%3B%20DROP%20TABLE%20cves%3B--")   # '; DROP TABLE cves;--
        self.assertIn("CVE-2011-2523", self.get("/cves"))          # table still there

    def test_cve_detail_shows_timeline_and_reasons(self):
        html = self.get("/cve/CVE-2011-2523")
        self.assertIn("Stage evidence", html)
        self.assertIn("Score breakdown", html)
        self.assertIn("17491", html)
        self.assertIn(f"{HOST}:21", html)   # seen in lab scan

    def test_cve_detail_lowercase_id(self):
        self.get("/cve/cve-2011-2523")

    def test_html_is_escaped(self):
        html = self.get("/cve/CVE-2011-2523")
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)

    def test_unknown_or_invalid_cve_is_404(self):
        self.get("/cve/CVE-1999-9999", 404)
        self.get("/cve/not-a-cve", 404)

    def test_scans(self):
        self.assertIn(HOST, self.get("/scans"))
        self.get("/scan/1", 302)            # redirects to the report view
        html = self.get("/scan/1/report")
        self.assertIn("vsftpd", html)
        self.assertIn("confirmed", html)
        self.assertIn("vsftpd", self.get("/scan/1/recon"))
        self.get("/scan/99", 404)
        self.get("/scan/99/report", 404)

    def test_no_scan_launching_endpoint(self):
        # The web UI is read-only: nothing accepts POST.
        for url in ("/", "/scans", "/scan/1", "/cves"):
            self.assertEqual(self.client.post(url).status_code, 405)


class TestBindHost(unittest.TestCase):

    def test_loopback_always_allowed(self):
        with mock.patch("config.LAB_NETWORKS", []):
            self.assertEqual(webapp.check_bind_host("127.0.0.1"), "127.0.0.1")

    def test_lab_address_allowed(self):
        with mock.patch("config.LAB_NETWORKS", ["192.168.59.0/24"]):
            self.assertEqual(webapp.check_bind_host("192.168.59.200"), "192.168.59.200")

    def test_all_interfaces_refused(self):
        with mock.patch("config.LAB_NETWORKS", ["192.168.59.0/24"]):
            with self.assertRaises(ValueError):
                webapp.check_bind_host("0.0.0.0")

    def test_outside_lab_refused(self):
        with mock.patch("config.LAB_NETWORKS", ["192.168.59.0/24"]):
            for host in ("192.168.159.137", "8.8.8.8", "kali.local"):
                with self.subTest(host=host), self.assertRaises(ValueError):
                    webapp.check_bind_host(host)

    def test_no_lab_configured_refuses_non_loopback(self):
        with mock.patch("config.LAB_NETWORKS", []):
            with self.assertRaises(ValueError):
                webapp.check_bind_host("192.168.59.200")


if __name__ == "__main__":
    unittest.main()
