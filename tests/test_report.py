"""Tests for PDF assessment reports (report.py) and the dashboard download route."""

import tempfile
import unittest
from pathlib import Path

import app as webapp
from tests.helpers import signed_in_client
import db
import report
import risk

HOST = "192.168.56.101"


def seed(db_path):
    """A small finished scan: one confirmed CVE, one likely CVE, one info finding."""
    db.init_db(db_path)
    conn = db.get_connection(db_path)
    with conn:
        conn.execute("""INSERT INTO cves (cve_id, published, last_modified, description, cvss_score, cvss_severity)
                        VALUES ('CVE-2011-2523', '2011-07-03T00:00:00.000', 'x', 'vsftpd backdoor', 9.8, 'CRITICAL')""")
        conn.execute("""INSERT INTO cves (cve_id, published, last_modified, description, cvss_score, cvss_severity)
                        VALUES ('CVE-2015-3306', '2015-05-18T00:00:00.000', 'x', 'proftpd', 10.0, 'CRITICAL')""")
        conn.execute("INSERT INTO scans (id, target, started_at, finished_at, status) VALUES (1, ?, 'x', 'x', 'done')", (HOST,))
        conn.execute("""INSERT INTO services (scan_id, host, port, protocol, state, service, product, version, cpe)
                        VALUES (1, ?, 21, 'tcp', 'open', 'ftp', 'vsftpd', '2.3.4', 'cpe:/a:vsftpd:vsftpd:2.3.4')""", (HOST,))
        conn.execute("""INSERT INTO services (scan_id, host, port, protocol, state, service, product, version, cpe)
                        VALUES (1, ?, 2121, 'tcp', 'open', 'ftp', 'ProFTPD', '1.3.1', 'cpe:/a:proftpd:proftpd:1.3.1')""", (HOST,))
        # Confirmed (nuclei) finding -> CVE-2011-2523
        conn.execute("""INSERT INTO findings (scan_id, tool, check_id, name, severity, host, port, matched_at, cve_ids, found_at)
                        VALUES (1, 'nuclei', 'CVE-2011-2523', 'vsftpd backdoor', 'critical', ?, 21, ?, 'CVE-2011-2523', 'x')""",
                     (HOST, f"{HOST}:21"))
        # Info finding (no CVE)
        conn.execute("""INSERT INTO findings (scan_id, tool, check_id, name, severity, host, port, matched_at, cve_ids, found_at)
                        VALUES (1, 'headers', 'missing-referrer-policy', 'Missing Referrer-Policy', 'info', ?, 2121, ?, '', 'x')""",
                     (HOST, f"{HOST}:2121"))
        conn.execute("""INSERT INTO correlations (scan_id, host, port, cve_id, method, confidence, evidence)
                        VALUES (1, ?, 21, 'CVE-2011-2523', 'nuclei', 'confirmed', 'CVE-2011-2523')""", (HOST,))
        conn.execute("""INSERT INTO correlations (scan_id, host, port, cve_id, method, confidence, evidence)
                        VALUES (1, ?, 2121, 'CVE-2015-3306', 'cpe', 'likely', 'cpe:2.3:a:proftpd:proftpd:1.3.1')""", (HOST,))
    conn.close()
    risk.rebuild(db_path)


class TestReport(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = Path(self.tmp.name) / "test.db"
        seed(self.db_path)

    def test_gather_tiers_and_counts(self):
        data = report.gather(1, self.db_path)
        self.assertEqual(data["scan"]["id"], 1)
        self.assertEqual(data["counts"]["confirmed"], 1)
        self.assertEqual(data["counts"]["likely"], 1)
        self.assertEqual(data["counts"]["info"], 1)
        # asset score = risk_score * factor; confirmed uses factor 1.0
        conf = data["tiers"]["confirmed"][0]
        self.assertAlmostEqual(conf["asset_score"], (conf["risk_score"] or 0) * 1.0, places=1)
        likely = data["tiers"]["likely"][0]
        self.assertAlmostEqual(likely["asset_score"], round((likely["risk_score"] or 0) * 0.7, 1), places=1)

    def test_build_report_writes_valid_pdf(self):
        out = Path(self.tmp.name) / "r.pdf"
        summary = report.build_report(1, out, db_path=self.db_path)
        self.assertEqual(summary["scan_id"], 1)
        self.assertEqual(summary["confirmed"], 1)
        self.assertEqual(summary["likely"], 1)
        self.assertEqual(summary["info"], 1)
        self.assertTrue(out.exists())
        with open(out, "rb") as fh:
            head = fh.read(5)
        self.assertEqual(head, b"%PDF-")
        self.assertGreater(out.stat().st_size, 1000)

    def test_build_report_default_path(self):
        summary = report.build_report(1, db_path=self.db_path)
        self.assertTrue(summary["path"].endswith("scan_1_report.pdf"))
        self.assertTrue(Path(summary["path"]).exists())

    def test_report_bytes_in_memory(self):
        pdf, summary = report.report_bytes(1, self.db_path)
        self.assertTrue(pdf.startswith(b"%PDF-"))
        self.assertEqual(summary["scan_id"], 1)

    def test_latest_scan_when_none(self):
        summary = report.build_report(None, Path(self.tmp.name) / "latest.pdf", db_path=self.db_path)
        self.assertEqual(summary["scan_id"], 1)

    def test_unknown_scan_raises(self):
        with self.assertRaises(ValueError):
            report.gather(999, self.db_path)

    def test_no_scans_returns_none(self):
        empty = Path(self.tmp.name) / "empty.db"
        db.init_db(empty)
        self.assertIsNone(report.gather(None, empty))
        self.assertIsNone(report.build_report(None, db_path=empty))


class TestReportRoute(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = Path(self.tmp.name) / "test.db"
        seed(self.db_path)
        self.client = signed_in_client(self.db_path, tmpdir=self.tmp.name)

    def test_report_pdf_route(self):
        r = self.client.get("/scan/1/report.pdf")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.mimetype, "application/pdf")
        self.assertTrue(r.get_data().startswith(b"%PDF-"))

    def test_report_pdf_latest(self):
        r = self.client.get("/report.pdf")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.mimetype, "application/pdf")

    def test_report_pdf_unknown_scan_404(self):
        self.assertEqual(self.client.get("/scan/99/report.pdf").status_code, 404)

    def test_report_page_has_download_link(self):
        html = self.client.get("/scan/1/report").get_data(as_text=True)
        self.assertIn("/scan/1/report.pdf", html)


if __name__ == "__main__":
    unittest.main()
