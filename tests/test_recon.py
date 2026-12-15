"""Tests for recon.py. Nmap and WhatWeb are faked: nothing is scanned."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import db
import recon
import scope

LAB = ["192.168.56.0/24"]
TARGET = "192.168.56.101"

NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="192.168.56.101" addrtype="ipv4"/>
    <address addr="08:00:27:00:00:01" addrtype="mac"/>
    <ports>
      <port protocol="tcp" portid="21">
        <state state="open"/>
        <service name="ftp" product="vsftpd" version="2.3.4">
          <cpe>cpe:/a:vsftpd:vsftpd:2.3.4</cpe>
        </service>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="Apache httpd" version="2.2.8" extrainfo="(Ubuntu) DAV/2">
          <cpe>cpe:/a:apache:http_server:2.2.8</cpe>
        </service>
      </port>
      <port protocol="tcp" portid="25">
        <state state="filtered"/>
        <service name="smtp"/>
      </port>
    </ports>
  </host>
  <host>
    <status state="down"/>
    <address addr="192.168.56.102" addrtype="ipv4"/>
  </host>
</nmaprun>
"""

WHATWEB_JSON = json.dumps([
    {"target": "http://192.168.56.101:80", "http_status": 200,
     "plugins": {"Apache": {"version": ["2.2.8"]},
                 "PHP": {"version": ["5.2.4-2ubuntu5.10"]},
                 "Title": {"string": ["Metasploitable2 - Linux"]}}},
    {},
])


def fake_run(cmd, **kwargs):
    """Stand-in for subprocess.run: answers like nmap / whatweb would."""
    if cmd[0] == "nmap":
        return subprocess.CompletedProcess(cmd, 0, stdout=NMAP_XML, stderr="")
    if cmd[0] == "whatweb":
        log = next(a.split("=", 1)[1] for a in cmd if a.startswith("--log-json="))
        Path(log).write_text(WHATWEB_JSON)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
    raise AssertionError(f"unexpected command {cmd}")


class TestParsers(unittest.TestCase):

    def test_nmap_open_ports_only(self):
        services = recon.parse_nmap_xml(NMAP_XML)
        self.assertEqual([s["port"] for s in services], [21, 80])   # filtered + down host skipped
        ftp = services[0]
        self.assertEqual(ftp["host"], TARGET)                       # IP, not MAC
        self.assertEqual((ftp["product"], ftp["version"]), ("vsftpd", "2.3.4"))
        self.assertEqual(ftp["cpe"], "cpe:/a:vsftpd:vsftpd:2.3.4")

    def test_bad_xml_raises(self):
        with self.assertRaises(recon.ReconError):
            recon.parse_nmap_xml("not xml")

    def test_http_urls(self):
        services = recon.parse_nmap_xml(NMAP_XML)
        self.assertEqual(recon.http_urls(services), ["http://192.168.56.101:80"])
        ssl = [{"host": TARGET, "port": 8443, "service": "http", "tunnel": "ssl"}]
        self.assertEqual(recon.http_urls(ssl), ["https://192.168.56.101:8443"])

    def test_whatweb_json(self):
        results = recon.parse_whatweb_json(WHATWEB_JSON)
        self.assertEqual(len(results), 1)   # empty {} ignored
        rows = {r["plugin"]: r for r in recon.fingerprint_rows(results[0])}
        self.assertEqual(rows["Apache"]["version"], "2.2.8")
        self.assertEqual(rows["Title"]["detail"], "Metasploitable2 - Linux")

    def test_whatweb_one_object_per_line(self):
        text = '[\n{"target": "http://x", "plugins": {}},\n{"target": "http://y", "plugins": {}}\n]'
        self.assertEqual(len(recon.parse_whatweb_json(text.replace("}},", "}},\n"))), 2)
        self.assertEqual(recon.parse_whatweb_json(""), [])

    def test_nmap_command_has_no_shell(self):
        cmd = recon.nmap_command(TARGET)
        self.assertIsInstance(cmd, list)
        self.assertEqual(cmd[-1], TARGET)
        self.assertIn("-p-", recon.nmap_command(TARGET, all_ports=True))


class TestRunRecon(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "test.db"
        for target, value in (("config.LAB_NETWORKS", LAB),):
            p = mock.patch(target, value)
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        self.tmp.cleanup()

    def query(self, sql):
        conn = db.get_connection(self.db_path)
        rows = conn.execute(sql).fetchall()
        conn.close()
        return rows

    def test_full_scan_stored(self):
        with mock.patch("recon.subprocess.run", side_effect=fake_run):
            scan_id = recon.run_recon(TARGET, db_path=self.db_path, log=lambda *_: None)
        scan = self.query(f"SELECT * FROM scans WHERE id={scan_id}")[0]
        self.assertEqual(scan["status"], "done")
        self.assertEqual(len(self.query("SELECT * FROM services")), 2)
        plugins = {r["plugin"] for r in self.query("SELECT plugin FROM web_fingerprints")}
        self.assertEqual(plugins, {"Apache", "PHP", "Title"})

    def test_out_of_scope_never_runs_a_tool(self):
        with mock.patch("recon.subprocess.run") as run:
            for target in ("8.8.8.8", "example.com", "192.168.0.0/16"):
                with self.subTest(target=target), self.assertRaises(scope.ScopeError):
                    recon.run_recon(target, db_path=self.db_path, log=lambda *_: None)
            run.assert_not_called()

    def test_no_lab_configured_never_runs_a_tool(self):
        with mock.patch("config.LAB_NETWORKS", []), mock.patch("recon.subprocess.run") as run:
            with self.assertRaises(scope.ScopeError):
                recon.run_recon(TARGET, db_path=self.db_path, log=lambda *_: None)
            run.assert_not_called()

    def test_nmap_failure_marks_scan_failed(self):
        failed = subprocess.CompletedProcess([], 1, stdout="", stderr="boom")
        with mock.patch("recon.subprocess.run", return_value=failed):
            with self.assertRaises(recon.ReconError):
                recon.run_recon(TARGET, db_path=self.db_path, log=lambda *_: None)
        scan = self.query("SELECT * FROM scans")[0]
        self.assertEqual(scan["status"], "failed")
        self.assertIn("boom", scan["error"])

    def test_whatweb_skipped_option(self):
        calls = []
        def record(cmd, **kw):
            calls.append(cmd[0])
            return fake_run(cmd, **kw)
        with mock.patch("recon.subprocess.run", side_effect=record):
            recon.run_recon(TARGET, whatweb=False, db_path=self.db_path, log=lambda *_: None)
        self.assertEqual(calls, ["nmap"])


if __name__ == "__main__":
    unittest.main()
