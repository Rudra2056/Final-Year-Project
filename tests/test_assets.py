"""Tests for the asset inventory (assets.py)."""

import tempfile
import unittest
from pathlib import Path

import assets
import config
import db


class TestAssets(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = Path(self.tmp.name) / "t.db"
        db.init_db(self.db_path)

    def test_level_names_resolve(self):
        self.assertEqual(assets.criticality_value("high"), config.ASSET_CRITICALITY_LEVELS["high"])
        self.assertEqual(assets.exposure_value("internet"), 100)
        self.assertEqual(assets.criticality_value(42), 42)
        self.assertIsNone(assets.criticality_value(None))

    def test_out_of_range_rejected(self):
        with self.assertRaises(assets.AssetError):
            assets.criticality_value(150)
        with self.assertRaises(assets.AssetError):
            assets.exposure_value(-1)

    def test_unknown_level_rejected(self):
        with self.assertRaises(assets.AssetError):
            assets.criticality_value("ultra")

    def test_upsert_creates_and_updates(self):
        a = assets.upsert("192.168.56.101", hostname="metasploitable",
                          criticality="high", exposure=90, db_path=self.db_path)
        self.assertEqual(a["criticality"], 75)
        self.assertEqual(a["exposure"], 90)
        self.assertEqual(a["reviewed"], 1)
        # Update only hostname; keep the rest.
        a2 = assets.upsert("192.168.56.101", os="Linux 2.6", db_path=self.db_path)
        self.assertEqual(a2["criticality"], 75)
        self.assertEqual(a2["os"], "Linux 2.6")

    def test_upsert_requires_ip(self):
        with self.assertRaises(assets.AssetError):
            assets.upsert("", db_path=self.db_path)

    def test_resolve_asset_defaults_when_unknown(self):
        crit, expo, known = assets.resolve_asset("10.0.0.9", self.db_path)
        self.assertFalse(known)
        self.assertEqual(crit, config.ASSET_DEFAULT_CRITICALITY)
        self.assertEqual(expo, config.ASSET_DEFAULT_EXPOSURE)

    def test_discover_from_scan_creates_unreviewed_stubs(self):
        conn = db.get_connection(self.db_path)
        with conn:
            conn.execute("INSERT INTO scans (id, target, started_at, status) "
                         "VALUES (1, '192.168.56.101', 'x', 'done')")
            conn.execute("""INSERT INTO services (scan_id, host, port, protocol, state)
                            VALUES (1, '192.168.56.101', 21, 'tcp', 'open')""")
        conn.close()
        n = assets.discover_from_scan(1, self.db_path)
        self.assertEqual(n, 1)
        a = assets.get("192.168.56.101", self.db_path)
        self.assertEqual(a["reviewed"], 0)   # flagged as not yet reviewed
        # Discovering again does not overwrite or duplicate.
        self.assertEqual(assets.discover_from_scan(1, self.db_path), 0)

    def test_discover_preserves_reviewed_values(self):
        conn = db.get_connection(self.db_path)
        with conn:
            conn.execute("INSERT INTO scans (id, target, started_at, status) "
                         "VALUES (1, '192.168.56.101', 'x', 'done')")
            conn.execute("""INSERT INTO services (scan_id, host, port, protocol, state)
                            VALUES (1, '192.168.56.101', 21, 'tcp', 'open')""")
        conn.close()
        assets.upsert("192.168.56.101", criticality="critical", db_path=self.db_path)
        assets.discover_from_scan(1, self.db_path)
        a = assets.get("192.168.56.101", self.db_path)
        self.assertEqual(a["criticality"], 100)   # analyst value kept
        self.assertEqual(a["reviewed"], 1)


if __name__ == "__main__":
    unittest.main()
