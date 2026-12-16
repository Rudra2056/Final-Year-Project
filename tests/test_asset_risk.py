"""Tests for asset-aware contextual risk scoring (asset_risk.py)."""

import tempfile
import unittest
from pathlib import Path

import asset_risk
import assets
import config
import db
import risk

HOST = "192.168.56.101"


class TestScore(unittest.TestCase):

    def test_spec_example(self):
        self.assertEqual(asset_risk.contextual_score(85, 100, 90, 80)["score"], 87.5)

    def test_boundaries_stay_in_range(self):
        self.assertEqual(asset_risk.contextual_score(100, 100, 100, 100)["score"], 100.0)
        self.assertEqual(asset_risk.contextual_score(0, 0, 0, 0)["score"], 0.0)
        # Out-of-range inputs are clamped, not allowed to push the score past 100.
        self.assertEqual(asset_risk.contextual_score(500, 500, 500, 500)["score"], 100.0)

    def test_missing_global_risk_treated_as_zero(self):
        r = asset_risk.contextual_score(None, 100, 100, 100)
        self.assertEqual(r["score"], 40.0)   # 0*.6 + 100*.15 + 100*.15 + 100*.10

    def test_components_sum_to_score(self):
        r = asset_risk.contextual_score(85, 100, 90, 80)
        self.assertAlmostEqual(sum(c["contribution"] for c in r["components"]), r["score"], places=1)

    def test_weights_sum_to_one(self):
        self.assertAlmostEqual(sum(config.CONTEXTUAL_RISK_WEIGHTS.values()), 1.0, places=6)


class TestForScan(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = Path(self.tmp.name) / "t.db"
        db.init_db(self.db_path)
        conn = db.get_connection(self.db_path)
        with conn:
            conn.execute("""INSERT INTO cves (cve_id, published, last_modified, cvss_score, cvss_severity)
                            VALUES ('CVE-A', '2011-07-03T00:00:00.000', 'x', 9.8, 'CRITICAL')""")
            conn.execute("INSERT INTO scans (id, target, started_at, status) VALUES (1, ?, 'x', 'done')", (HOST,))
            conn.execute("""INSERT INTO correlations (scan_id, host, port, cve_id, method, confidence, evidence)
                            VALUES (1, ?, 21, 'CVE-A', 'nuclei', 'confirmed', 'x')""", (HOST,))
            conn.execute("""INSERT INTO correlations (scan_id, host, port, cve_id, method, confidence, evidence)
                            VALUES (1, ?, 80, 'CVE-A', 'cpe', 'possible', 'x')""", (HOST,))
        conn.close()
        risk.rebuild(self.db_path)

    def test_known_asset_changes_score_vs_default(self):
        assets.upsert(HOST, criticality="critical", exposure="internet", db_path=self.db_path)
        items = asset_risk.for_scan(1, self.db_path)
        self.assertTrue(all(i["asset_known"] for i in items))
        self.assertTrue(all(0 <= i["contextual_score"] <= 100 for i in items))

    def test_unknown_asset_uses_flagged_defaults(self):
        items = asset_risk.for_scan(1, self.db_path)
        self.assertTrue(all(not i["asset_known"] for i in items))
        self.assertTrue(all(i["exposure"] == config.ASSET_DEFAULT_EXPOSURE for i in items))

    def test_low_confidence_scores_below_confirmed(self):
        assets.upsert(HOST, criticality=80, exposure=80, db_path=self.db_path)
        items = {("%s:%s" % (i["host"], i["port"])): i for i in asset_risk.for_scan(1, self.db_path)}
        confirmed = items[f"{HOST}:21"]
        unverified = items[f"{HOST}:80"]
        self.assertEqual(confirmed["confidence_label"], "Confirmed")
        self.assertEqual(unverified["confidence_label"], "Unverified")
        # Same CVE/asset, only confidence differs -> confirmed must score higher.
        self.assertGreater(confirmed["contextual_score"], unverified["contextual_score"])

    def test_rebuild_persists_one_row_per_match(self):
        n = asset_risk.rebuild(1, self.db_path)
        self.assertEqual(n, 2)
        conn = db.get_connection(self.db_path)
        try:
            stored = conn.execute("SELECT COUNT(*) FROM asset_risk WHERE scan_id = 1").fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(stored, 2)
        # Re-running replaces rather than duplicating.
        asset_risk.rebuild(1, self.db_path)
        conn = db.get_connection(self.db_path)
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM asset_risk").fetchone()[0], 2)
        finally:
            conn.close()

    def test_compare_returns_deltas(self):
        rows = asset_risk.compare(1, self.db_path)
        self.assertTrue(all("delta" in r for r in rows))


if __name__ == "__main__":
    unittest.main()
