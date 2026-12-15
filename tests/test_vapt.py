"""Tests for vapt.py. Nuclei and HTTP are faked: nothing is scanned."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from requests.structures import CaseInsensitiveDict

import db
import scope
import vapt

LAB = ["192.168.56.0/24"]
HOST = "192.168.56.101"

NUCLEI_JSONL = "\n".join(json.dumps(x) for x in [
    {"template-id": "CVE-2011-2523", "host": f"{HOST}:21", "matched-at": f"{HOST}:21",
     "info": {"name": "vsftpd 2.3.4 - Backdoor Command Execution", "severity": "critical",
              "classification": {"cve-id": ["cve-2011-2523"], "cwe-id": ["cwe-78"]}}},
    {"template-id": "tomcat-default-login", "host": f"http://{HOST}:8180",
     "matched-at": f"http://{HOST}:8180/manager/html", "matcher-name": "tomcat:tomcat",
     "info": {"name": "Apache Tomcat Manager Default Login", "severity": "high"}},
    # a finding for a host outside the lab must never be stored
    {"template-id": "apache-detect", "host": "http://8.8.8.8", "matched-at": "http://8.8.8.8",
     "info": {"name": "Apache Detect", "severity": "info"}},
]) + "\nnot json\n"


def fake_nuclei(cmd, **kwargs):
    out = cmd[cmd.index("-jle") + 1]
    Path(out).write_text(NUCLEI_JSONL)
    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")


def fake_session(headers):
    session = mock.Mock()
    session.get.return_value = mock.Mock(headers=CaseInsensitiveDict(headers))
    return session


class TestParsing(unittest.TestCase):

    def test_host_and_port(self):
        self.assertEqual(vapt.host_and_port(f"{HOST}:21"), (HOST, 21))
        self.assertEqual(vapt.host_and_port(f"http://{HOST}/x"), (HOST, 80))
        self.assertEqual(vapt.host_and_port(f"https://{HOST}"), (HOST, 443))
        self.assertEqual(vapt.host_and_port(f"http://{HOST}:8180/manager"), (HOST, 8180))

    def test_nuclei_jsonl(self):
        findings = vapt.parse_nuclei_jsonl(NUCLEI_JSONL)
        self.assertEqual(len(findings), 3)   # bad line skipped
        vsftpd = findings[0]
        self.assertEqual(vsftpd["cve_ids"], "CVE-2011-2523")
        self.assertEqual(vsftpd["cwe_ids"], "CWE-78")
        self.assertEqual((vsftpd["host"], vsftpd["port"]), (HOST, 21))
        self.assertEqual(findings[1]["port"], 8180)
        self.assertIn("tomcat:tomcat", findings[1]["evidence"])

    def test_nuclei_command_is_safe(self):
        cmd = vapt.nuclei_command("t.txt", "o.jsonl")
        for flag in ("-ni", "-dr", "-duc", "-id"):
            self.assertIn(flag, cmd)
        self.assertIn("CVE-2011-2523", cmd[cmd.index("-id") + 1])


class TestHeaders(unittest.TestCase):

    def ids(self, url, headers):
        return {f["check_id"] for f in vapt.check_headers(url, CaseInsensitiveDict(headers))}

    def test_bare_apache_like_metasploitable(self):
        ids = self.ids(f"http://{HOST}:80", {"Server": "Apache/2.2.8 (Ubuntu) DAV/2",
                                              "X-Powered-By": "PHP/5.2.4-2ubuntu5.10"})
        self.assertTrue({"missing-csp", "missing-x-frame-options", "missing-x-content-type-options",
                         "server-version-disclosure", "x-powered-by-disclosure"} <= ids)
        self.assertNotIn("missing-hsts", ids)   # HSTS only matters on HTTPS

    def test_well_configured_site(self):
        ids = self.ids(f"https://{HOST}", {
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "camera=()", "Strict-Transport-Security": "max-age=31536000",
            "Server": "nginx"})
        self.assertEqual(ids, set())   # frame-ancestors covers X-Frame-Options

    def test_header_names_are_case_insensitive(self):
        ids = self.ids(f"http://{HOST}", {"content-security-policy": "default-src 'self'"})
        self.assertNotIn("missing-csp", ids)


class TestRunVapt(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "test.db"
        p = mock.patch("config.LAB_NETWORKS", LAB)
        p.start()
        self.addCleanup(p.stop)
        db.init_db(self.db_path)
        conn = db.get_connection(self.db_path)
        with conn:
            conn.execute("INSERT INTO scans (id, target, started_at, status) VALUES (1, ?, 'x', 'done')",
                         (HOST,))
            conn.executemany(
                "INSERT INTO services (scan_id, host, port, protocol, state, service) VALUES (1, ?, ?, 'tcp', 'open', ?)",
                [(HOST, 21, "ftp"), (HOST, 80, "http"), (HOST, 8180, "http")])
        conn.close()

    def tearDown(self):
        self.tmp.cleanup()

    def findings(self):
        conn = db.get_connection(self.db_path)
        rows = conn.execute("SELECT * FROM findings").fetchall()
        conn.close()
        return rows

    def run_vapt(self, **kw):
        with mock.patch("vapt.subprocess.run", side_effect=fake_nuclei) as run:
            count = vapt.run_vapt(1, db_path=self.db_path, session=fake_session({"Server": "Apache/2.2.8"}),
                                  log=lambda *_: None, **kw)
        return count, run

    def test_stores_findings_and_drops_out_of_lab_hosts(self):
        count, run = self.run_vapt()
        rows = self.findings()
        self.assertEqual(count, len(rows))
        self.assertTrue(all(r["host"] == HOST for r in rows))
        self.assertIn("CVE-2011-2523", {r["check_id"] for r in rows})
        self.assertIn("headers", {r["tool"] for r in rows})
        # nuclei got the host and both web URLs
        targets_file_arg = run.call_args.args[0][run.call_args.args[0].index("-l") + 1]
        self.assertTrue(targets_file_arg.endswith("targets.txt"))

    def test_rerun_replaces_findings(self):
        first, _ = self.run_vapt()
        self.run_vapt()
        self.assertEqual(len(self.findings()), first)

    def test_headers_only_keeps_nuclei_findings(self):
        self.run_vapt()
        nuclei_before = sum(r["tool"] == "nuclei" for r in self.findings())
        self.run_vapt(nuclei=False)
        self.assertEqual(sum(r["tool"] == "nuclei" for r in self.findings()), nuclei_before)

    def test_scan_out_of_scope_refused_without_running_tools(self):
        with mock.patch("config.LAB_NETWORKS", ["10.10.10.0/24"]), \
             mock.patch("vapt.subprocess.run") as run:
            with self.assertRaises(scope.ScopeError):
                vapt.run_vapt(1, db_path=self.db_path, log=lambda *_: None)
            run.assert_not_called()

    def test_unknown_scan(self):
        with self.assertRaises(vapt.VaptError):
            vapt.run_vapt(99, db_path=self.db_path, log=lambda *_: None)

    def test_nuclei_failure_raises(self):
        failed = subprocess.CompletedProcess([], 1, stdout="", stderr="boom")
        with mock.patch("vapt.subprocess.run", return_value=failed):
            with self.assertRaises(vapt.VaptError):
                vapt.run_vapt(1, db_path=self.db_path, session=fake_session({}), log=lambda *_: None)


if __name__ == "__main__":
    unittest.main()
