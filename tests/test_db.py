"""Tests for db.py. They use a temporary database, never the real one."""

import tempfile
import unittest
from pathlib import Path

import db


class TestDb(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "test.db"
        db.init_db(self.db_path)

    def tearDown(self):
        self.tmp.cleanup()

    def test_cves_table_exists(self):
        conn = db.get_connection(self.db_path)
        row = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='cves'"
        ).fetchone()
        conn.close()
        self.assertIsNotNone(row)

    def test_init_db_twice_does_not_crash(self):
        db.init_db(self.db_path)   # setUp already ran it once

    def test_rows_readable_by_column_name(self):
        conn = db.get_connection(self.db_path)
        conn.execute(
            "INSERT INTO cves (cve_id, published, last_modified) VALUES (?, ?, ?)",
            ("CVE-2021-44228", "2021-12-10T10:15:09", "2021-12-10T10:15:09"),
        )
        row = conn.execute("SELECT * FROM cves").fetchone()
        conn.close()
        self.assertEqual(row["cve_id"], "CVE-2021-44228")


if __name__ == "__main__":
    unittest.main()
