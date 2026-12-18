"""Recon page: ports open in the previous scan of the same target but missing
from this one are listed as closed. Worked out at page load, never stored."""

import tempfile
import unittest
from pathlib import Path

from tests.helpers import signed_in_client
import db

HOST = "192.168.56.101"
OTHER = "192.168.56.102"


def add_scan(conn, scan_id, target, ports, status="done", host=None):
    conn.execute("INSERT INTO scans (id, target, started_at, status) VALUES (?, ?, 'x', ?)",
                 (scan_id, target, status))
    for port, service, product, version in ports:
        conn.execute("""INSERT INTO services (scan_id, host, port, protocol, state, service, product, version)
                        VALUES (?, ?, ?, 'tcp', 'open', ?, ?, ?)""",
                     (scan_id, host or target, port, service, product, version))


FTP = (21, "ftp", "vsftpd", "2.3.4")
SSH = (22, "ssh", "OpenSSH", "4.7p1")
BACKDOOR = (6200, "ftp", "vsftpd", "2.3.4")
HTTP = (80, "http", "Apache httpd", "2.2.8")


class TestClosedPorts(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db_path = Path(cls.tmp.name) / "test.db"
        db.init_db(cls.db_path)
        conn = db.get_connection(cls.db_path)
        with conn:
            add_scan(conn, 1, HOST, [FTP, SSH, BACKDOOR])        # first scan of HOST
            add_scan(conn, 2, OTHER, [HTTP])                     # different target: ignored
            add_scan(conn, 3, HOST, [FTP], status="failed")      # failed: skipped
            add_scan(conn, 4, HOST, [FTP, SSH])                  # 6200 gone since scan 1
            add_scan(conn, 5, HOST, [FTP, SSH, HTTP])            # nothing gone since scan 4
        conn.close()
        cls.client = signed_in_client(cls.db_path, tmpdir=cls.tmp.name)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def page(self, scan_id):
        r = self.client.get(f"/scan/{scan_id}/recon")
        self.assertEqual(r.status_code, 200)
        return r.get_data(as_text=True)

    def test_port_missing_since_previous_scan_is_closed(self):
        html = self.page(4)
        self.assertIn("6200/tcp", html)
        self.assertIn('class="portstate closed"', html)
        self.assertIn("open in scan #1", html)

    def test_skips_failed_scan_and_other_target(self):
        # Scan 3 (failed) and scan 2 (other target) would both make 22 look closed.
        html = self.page(4)
        self.assertEqual(html.count('class="portstate closed"'), 1)
        self.assertNotIn("scan #3", html)
        self.assertNotIn("scan #2", html)

    def test_first_scan_of_target_has_no_closed_rows_or_note(self):
        html = self.page(1)
        self.assertNotIn('class="portstate closed"', html)
        self.assertNotIn("not seen in this scan", html)

    def test_nothing_closed_shows_note_but_no_closed_rows(self):
        html = self.page(5)
        self.assertNotIn('class="portstate closed"', html)
        self.assertIn("open in scan #4", html)

    def test_open_ports_tile_counts_open_only(self):
        html = self.page(4)
        self.assertRegex(html, r'Open ports</div><div class="v num">2<')

    def test_latest_recon_page_uses_latest_scan(self):
        html = self.client.get("/recon").get_data(as_text=True)
        self.assertIn("open in scan #4", html)

    def test_missing_scan_still_404(self):
        self.assertEqual(self.client.get("/scan/99/recon").status_code, 404)

    def test_closed_ports_are_not_stored(self):
        conn = db.get_connection(self.db_path)
        try:
            self.page(4)
            n = conn.execute("SELECT COUNT(*) FROM services WHERE state != 'open'").fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(n, 0)


if __name__ == "__main__":
    unittest.main()
