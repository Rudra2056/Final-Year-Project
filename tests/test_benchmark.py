"""Tests for the ranking benchmark (benchmark.py)."""

import tempfile
import unittest
from pathlib import Path

import benchmark
import db
import risk

HOST = "192.168.56.101"


class TestBenchmark(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = Path(self.tmp.name) / "t.db"
        db.init_db(self.db_path)
        conn = db.get_connection(self.db_path)
        with conn:
            # High CVSS but nothing else.
            conn.execute("""INSERT INTO cves (cve_id, published, last_modified, cvss_score, cvss_severity)
                            VALUES ('CVE-HI', '2020-01-01T00:00:00.000', 'x', 9.8, 'CRITICAL')""")
            # Lower CVSS but exploited + KEV (VulnChronix should rank it up).
            conn.execute("""INSERT INTO cves (cve_id, published, last_modified, cvss_score, cvss_severity)
                            VALUES ('CVE-LO', '2020-01-01T00:00:00.000', 'x', 6.0, 'MEDIUM')""")
            conn.execute("""INSERT INTO exploits (cve_id, source, ref, published, verified)
                            VALUES ('CVE-LO', 'exploitdb', '1', '2020-01-02', 1)""")
            conn.execute("INSERT INTO kev (cve_id, date_added, ransomware_use) VALUES ('CVE-LO', '2020-02-01', 1)")
            conn.execute("INSERT INTO scans (id, target, started_at, status) VALUES (1, ?, 'x', 'done')", (HOST,))
            for port, cve in ((21, "CVE-HI"), (22, "CVE-LO")):
                conn.execute("""INSERT INTO correlations (scan_id, host, port, cve_id, method, confidence, evidence)
                                VALUES (1, ?, ?, ?, 'cpe', 'likely', 'x')""", (HOST, port, cve))
        conn.close()
        risk.rebuild(self.db_path)

    def test_rankings_have_all_three_scores(self):
        items = benchmark.rankings(1, self.db_path)
        self.assertEqual(len(items), 2)
        for i in items:
            self.assertIn("cvss", i)
            self.assertIn("global_risk", i)
            self.assertIn("contextual", i)
            self.assertIsNotNone(i["rank_cvss"])
            self.assertIsNotNone(i["rank_global"])

    def test_rankings_can_differ(self):
        items = {i["cve_id"]: i for i in benchmark.rankings(1, self.db_path)}
        # CVSS ranks CVE-HI first; VulnChronix (exploit+KEV+ransomware) lifts CVE-LO above it.
        self.assertEqual(items["CVE-HI"]["rank_cvss"], 1)
        self.assertEqual(items["CVE-LO"]["rank_global"], 1)

    def test_compare_reports_agreement_metrics(self):
        res = benchmark.compare(1, self.db_path, top_n=2)
        self.assertEqual(res["count"], 2)
        self.assertIn("cvss_vs_global", res["overlap"])
        self.assertIn("cvss_vs_global", res["spearman"])
        # Two items, reversed order -> Spearman = -1.
        self.assertEqual(res["spearman"]["cvss_vs_global"], -1.0)

    def test_spearman_none_when_too_few(self):
        # A single-item scan can't have a rank correlation.
        conn = db.get_connection(self.db_path)
        with conn:
            conn.execute("INSERT INTO scans (id, target, started_at, status) VALUES (2, ?, 'x', 'done')", (HOST,))
            conn.execute("""INSERT INTO correlations (scan_id, host, port, cve_id, method, confidence, evidence)
                            VALUES (2, ?, 21, 'CVE-HI', 'cpe', 'likely', 'x')""", (HOST,))
        conn.close()
        res = benchmark.compare(2, self.db_path)
        self.assertIsNone(res["spearman"]["cvss_vs_global"])


if __name__ == "__main__":
    unittest.main()
