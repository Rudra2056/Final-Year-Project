"""Tests for the dashboard views added for the four new features."""

import tempfile
import unittest
from datetime import date, timedelta
from pathlib import Path

import app as webapp
from tests.helpers import signed_in_client
import assets
import db
import epss_history as eh
import remediation
import risk

HOST = "192.168.56.101"


def d(days_ago):
    return (date.today() - timedelta(days=days_ago)).isoformat()


class TestFeatureViews(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db_path = Path(cls.tmp.name) / "t.db"
        db.init_db(cls.db_path)
        conn = db.get_connection(cls.db_path)
        with conn:
            conn.execute("""INSERT INTO cves (cve_id, published, last_modified, cvss_score, cvss_severity)
                            VALUES ('CVE-2011-2523', '2011-07-03T00:00:00.000', 'x', 9.8, 'CRITICAL')""")
            conn.execute("INSERT INTO kev (cve_id, date_added, ransomware_use) VALUES ('CVE-2011-2523', '2021-11-03', 1)")
            conn.execute("""INSERT INTO exploits (cve_id, source, ref, published, verified)
                            VALUES ('CVE-2011-2523', 'exploitdb', '17491', '2011-07-05', 1)""")
            conn.execute("INSERT INTO scans (id, target, started_at, status) VALUES (1, ?, 'x', 'done')", (HOST,))
            conn.execute("""INSERT INTO services (scan_id, host, port, protocol, state, service, product, version, cpe)
                            VALUES (1, ?, 21, 'tcp', 'open', 'ftp', 'vsftpd', '2.3.4', 'cpe:/a:vsftpd:vsftpd:2.3.4')""", (HOST,))
            conn.execute("""INSERT INTO correlations (scan_id, host, port, cve_id, method, confidence, evidence)
                            VALUES (1, ?, 21, 'CVE-2011-2523', 'nuclei', 'confirmed', 'x')""", (HOST,))
        conn.close()
        risk.rebuild(cls.db_path)
        # Two days of EPSS history -> trends computable.
        eh.record("CVE-2011-2523", d(30), 0.20, 0.8, db_path=cls.db_path)
        eh.record("CVE-2011-2523", d(0), 0.95, 0.99, db_path=cls.db_path)
        assets.discover_from_scan(1, cls.db_path)
        assets.upsert(HOST, hostname="metasploitable", criticality="high",
                      exposure="internet", db_path=cls.db_path)
        remediation.set_status("CVE-2011-2523", HOST, 21, "In progress", db_path=cls.db_path)
        cls.client = signed_in_client(cls.db_path, tmpdir=cls.tmp.name)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def get(self, url, status=200):
        r = self.client.get(url)
        self.assertEqual(r.status_code, status, url)
        return r.get_data(as_text=True)

    def test_timeline_analytics_view(self):
        html = self.get("/analytics/timeline")
        self.assertIn("time-gap", html.lower())

    def test_epss_trends_view(self):
        html = self.get("/analytics/epss")
        self.assertIn("EPSS", html)
        self.assertIn("next 30 days", html)   # the EPSS meaning disclaimer

    def test_epss_trend_lookup(self):
        html = self.get("/analytics/epss?cve=CVE-2011-2523")
        self.assertIn("CVE-2011-2523", html)

    def test_epss_rising_window_is_configurable(self):
        # A chosen window is honoured and reflected in the heading/tile.
        html = self.get("/analytics/epss?window=2")
        self.assertIn("Rising (2d)", html)
        self.assertIn("Largest 2-day increases", html)
        # An unsupported window falls back to the default (30), not an error.
        html = self.get("/analytics/epss?window=999")
        self.assertIn("Rising (30d)", html)

    def test_assets_view_and_detail(self):
        self.assertIn(HOST, self.get("/assets?all=1"))
        detail = self.get("/assets/" + HOST)
        self.assertIn("Asset-aware risk", detail)
        self.assertIn("metasploitable", detail)

    def test_single_asset_opens_its_page(self):
        r = self.client.get("/assets")
        self.assertEqual(r.status_code, 302)
        self.assertTrue(r.headers["Location"].endswith("/assets/" + HOST))
        # The asset page links back to the full list, which does not redirect.
        self.assertIn('href="/assets?all=1"', self.get("/assets/" + HOST))

    def test_sidebar_groups(self):
        html = self.get("/assets?all=1")
        self.assertNotIn("Intelligence sources", html)
        analytics = html.split('aria-label="Analytics"')[1].split("</nav>")[0]
        self.assertIn("OWASP Top 10", analytics)

    def test_recon_links_to_scan_list(self):
        self.assertIn('href="/scans"', self.get("/recon"))

    def test_unknown_asset_404(self):
        self.get("/assets/10.0.0.9", 404)

    def test_remediation_view(self):
        html = self.get("/remediation")
        self.assertIn("In progress", html)
        self.assertIn("never auto-resolved", html.replace("\n", " "))

    def test_benchmark_view(self):
        html = self.get("/benchmark")
        self.assertIn("Ranking benchmark", html)

    def test_still_no_scan_launching_endpoint(self):
        # The new views must not add a way to start a scan from the web.
        for url in ("/analytics/timeline", "/assets", "/remediation", "/benchmark"):
            self.assertEqual(self.client.post(url).status_code, 405)


if __name__ == "__main__":
    unittest.main()
