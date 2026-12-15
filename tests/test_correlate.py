"""Tests for correlate.py. NVD is faked, so no internet is needed."""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

import correlate
import db

HOST = "192.168.56.101"


def vuln(cve_id, score=7.5):
    return {"cve": {
        "id": cve_id, "published": "2011-07-03T00:00:00.000", "lastModified": "2020-01-01T00:00:00.000",
        "descriptions": [{"lang": "en", "value": "test"}],
        "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
            "baseScore": score, "baseSeverity": "HIGH", "vectorString": "CVSS:3.1/x"}}]},
    }}


# What our fake NVD knows, keyed by the query it receives.
FAKE_NVD = {
    "cpe:2.3:a:vsftpd_project:vsftpd:2.3.4": [vuln("CVE-2011-2523", 9.8)],   # alias applied
    "cpe:2.3:a:apache:http_server:2.2.8": [vuln("CVE-2011-3192"), vuln("CVE-2012-0053")],
    "cpe:2.3:a:*:weirdd:1.0": [vuln("CVE-2099-0001")],                       # only via wildcard
    "CVE-2004-2687": [vuln("CVE-2004-2687", 9.3)],                           # by ID
}


def fake_session():
    session = mock.Mock()

    def get(url, params=None, **kw):
        key = params.get("virtualMatchString") or params.get("cveId")
        vulns = FAKE_NVD.get(key, [])
        return mock.Mock(status_code=200, json=lambda: {"totalResults": len(vulns), "vulnerabilities": vulns})

    session.get.side_effect = get
    return session


class TestParseCpe(unittest.TestCase):

    def test_nmap_cpe(self):
        self.assertEqual(correlate.parse_cpe("cpe:/a:vsftpd:vsftpd:2.3.4"), ("a", "vsftpd", "vsftpd", "2.3.4"))

    def test_cpe23(self):
        self.assertEqual(correlate.parse_cpe("cpe:2.3:a:apache:http_server:2.2.8:*:*:*:*:*:*:*"),
                         ("a", "apache", "http_server", "2.2.8"))

    def test_without_version_ignored(self):
        self.assertIsNone(correlate.parse_cpe("cpe:/o:linux:linux_kernel"))
        self.assertIsNone(correlate.parse_cpe("cpe:2.3:a:apache:http_server:*"))
        self.assertIsNone(correlate.parse_cpe("not a cpe"))


class TestCorrelate(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "test.db"
        for target in ("correlate.time.sleep", "nvd_client.time.sleep"):
            p = mock.patch(target)
            p.start()
            self.addCleanup(p.stop)
        db.init_db(self.db_path)
        conn = db.get_connection(self.db_path)
        with conn:
            conn.execute("INSERT INTO scans (id, target, started_at, status) VALUES (1, ?, 'x', 'done')", (HOST,))
            conn.executemany(
                "INSERT INTO services (scan_id, host, port, protocol, state, service, product, version, cpe) "
                "VALUES (1, ?, ?, 'tcp', 'open', ?, ?, ?, ?)",
                [(HOST, 21, "ftp", "vsftpd", "2.3.4", "cpe:/a:vsftpd:vsftpd:2.3.4"),
                 (HOST, 80, "http", "Apache httpd", "2.2.8", "cpe:/a:apache:http_server:2.2.8"),
                 (HOST, 9999, "x", "weirdd", "1.0", "cpe:/a:someone:weirdd:1.0"),
                 (HOST, 22, "ssh", "OpenSSH", None, "cpe:/o:linux:linux_kernel")])   # no version
            # Nuclei verified two CVEs: one also found by CPE, one only by Nuclei
            conn.executemany(
                "INSERT INTO findings (scan_id, tool, check_id, name, severity, host, port, cve_ids, found_at) "
                "VALUES (1, 'nuclei', ?, 'n', 'critical', ?, ?, ?, 'x')",
                [("CVE-2011-2523", HOST, 21, "CVE-2011-2523"),
                 ("CVE-2004-2687", HOST, 3632, "CVE-2004-2687")])
        conn.close()

    def tearDown(self):
        self.tmp.cleanup()

    def run_correlate(self):
        return correlate.correlate(1, db_path=self.db_path, session=fake_session(), log=lambda *_: None)

    def test_confidence_levels(self):
        self.run_correlate()
        result = {(r["port"], r["cve_id"]): r["confidence"] for r in correlate.ranked(1, self.db_path)}
        self.assertEqual(result[(21, "CVE-2011-2523")], "confirmed")    # best of nuclei + cpe
        self.assertEqual(result[(3632, "CVE-2004-2687")], "confirmed")
        self.assertEqual(result[(80, "CVE-2011-3192")], "likely")
        self.assertEqual(result[(9999, "CVE-2099-0001")], "possible")
        self.assertEqual(len(result), 5)                                # port 22 (no version) skipped

    def test_nuclei_only_cve_fetched_and_scored(self):
        self.run_correlate()
        top = correlate.ranked(1, self.db_path)
        distcc = next(r for r in top if r["cve_id"] == "CVE-2004-2687")
        self.assertIsNotNone(distcc["risk_score"])   # fetched by ID, then risk rebuilt

    def test_ranking_confirmed_first_then_risk(self):
        self.run_correlate()
        top = correlate.ranked(1, self.db_path)
        self.assertEqual([r["confidence"] for r in top[:2]], ["confirmed", "confirmed"])
        self.assertEqual(top[0]["cve_id"], "CVE-2011-2523")   # higher risk than distcc here
        self.assertEqual(top[-1]["confidence"], "possible")

    def test_rerun_replaces(self):
        first = self.run_correlate()
        self.assertEqual(self.run_correlate(), first)

    def test_unfinished_scan_refused(self):
        conn = db.get_connection(self.db_path)
        with conn:
            conn.execute("UPDATE scans SET status='failed'")
        conn.close()
        with self.assertRaises(correlate.CorrelateError):
            self.run_correlate()

    def test_unknown_scan(self):
        with self.assertRaises(correlate.CorrelateError):
            correlate.correlate(42, db_path=self.db_path, session=fake_session(), log=lambda *_: None)


if __name__ == "__main__":
    unittest.main()
