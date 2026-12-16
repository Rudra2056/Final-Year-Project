"""Tests for historical EPSS monitoring (epss_history.py)."""

import tempfile
import unittest
from datetime import date, timedelta
from pathlib import Path
from unittest import mock

import config
import db
import epss_history as eh


def d(days_ago):
    return (date.today() - timedelta(days=days_ago)).isoformat()


class TestStore(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = Path(self.tmp.name) / "t.db"
        db.init_db(self.db_path)

    def test_snapshot_copies_epss_and_prevents_duplicates(self):
        conn = db.get_connection(self.db_path)
        with conn:
            conn.execute("INSERT INTO epss (cve_id, epss, percentile, score_date) "
                         "VALUES ('CVE-A', 0.5, 0.9, ?)", (d(0),))
        conn.close()
        self.assertEqual(eh.snapshot_current(self.db_path), 1)
        # Second snapshot of the same (cve, date) adds nothing.
        self.assertEqual(eh.snapshot_current(self.db_path), 0)
        self.assertEqual(len(eh.history("CVE-A", self.db_path)), 1)

    def test_record_returns_false_on_duplicate(self):
        self.assertTrue(eh.record("CVE-B", d(0), 0.2, 0.3, db_path=self.db_path))
        self.assertFalse(eh.record("CVE-B", d(0), 0.2, 0.3, db_path=self.db_path))

    def test_history_sorted_oldest_first(self):
        eh.record("CVE-C", d(1), 0.3, db_path=self.db_path)
        eh.record("CVE-C", d(10), 0.1, db_path=self.db_path)
        pts = eh.history("CVE-C", self.db_path)
        self.assertEqual([p["score_date"] for p in pts], [d(10), d(1)])


class TestTrend(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = Path(self.tmp.name) / "t.db"
        db.init_db(self.db_path)

    def test_trend_windows_and_direction(self):
        eh.record("CVE-A", d(30), 0.10, db_path=self.db_path)
        eh.record("CVE-A", d(14), 0.20, db_path=self.db_path)
        eh.record("CVE-A", d(7), 0.35, db_path=self.db_path)
        eh.record("CVE-A", d(0), 0.60, db_path=self.db_path)
        t = eh.trend("CVE-A", self.db_path)
        self.assertEqual(t["current"], 0.60)
        # 7-day change: 0.60 - 0.35 = 0.25 -> increasing, significant
        self.assertAlmostEqual(t["windows"][7]["change"], 0.25, places=6)
        self.assertEqual(t["windows"][7]["direction"], "increasing")
        self.assertTrue(t["windows"][7]["significant"])
        # 30-day change: 0.60 - 0.10 = 0.50
        self.assertAlmostEqual(t["windows"][30]["change"], 0.50, places=6)

    def test_insufficient_history_is_none_not_zero(self):
        eh.record("CVE-A", d(2), 0.4, db_path=self.db_path)
        eh.record("CVE-A", d(0), 0.5, db_path=self.db_path)
        t = eh.trend("CVE-A", self.db_path)
        self.assertIsNone(t["windows"][30]["change"])     # no point 30 days back
        self.assertEqual(t["windows"][30]["direction"], "unknown")

    def test_stable_when_change_tiny(self):
        eh.record("CVE-A", d(7), 0.500, db_path=self.db_path)
        eh.record("CVE-A", d(0), 0.505, db_path=self.db_path)
        t = eh.trend("CVE-A", self.db_path)
        self.assertEqual(t["windows"][7]["direction"], "stable")

    def test_no_history_returns_none(self):
        self.assertIsNone(eh.trend("CVE-NONE", self.db_path))

    def test_rising_lists_biggest_increases(self):
        eh.record("CVE-UP", d(30), 0.10, db_path=self.db_path)
        eh.record("CVE-UP", d(0), 0.80, db_path=self.db_path)
        eh.record("CVE-FLAT", d(30), 0.50, db_path=self.db_path)
        eh.record("CVE-FLAT", d(0), 0.51, db_path=self.db_path)
        rows = eh.rising(self.db_path, window=30, min_change=0.10)
        self.assertEqual([r["cve_id"] for r in rows], ["CVE-UP"])
        self.assertAlmostEqual(rows[0]["change"], 0.70, places=6)


class TestApi(unittest.TestCase):

    def _resp(self, status=200, json_body=None, raise_exc=None):
        m = mock.Mock()
        m.status_code = status
        if raise_exc:
            m.json.side_effect = raise_exc
        else:
            m.json.return_value = json_body or {}
        return m

    def test_parse_time_series(self):
        body = {"status": "OK", "data": [{
            "cve": "CVE-A",
            "time-series": [
                {"date": "2026-01-01", "epss": "0.1", "percentile": "0.5"},
                {"date": "2026-01-08", "epss": "0.3", "percentile": "0.7"},
            ]}]}
        session = mock.Mock()
        session.get.return_value = self._resp(200, body)
        pts = eh.fetch_api_history("CVE-A", session=session)
        self.assertEqual([p["score_date"] for p in pts], ["2026-01-01", "2026-01-08"])
        self.assertEqual(pts[1]["epss"], 0.3)

    def test_rate_limit_then_raises(self):
        session = mock.Mock()
        session.get.return_value = self._resp(429)
        with mock.patch("time.sleep"):
            with self.assertRaises(eh.EpssApiError):
                eh.fetch_api_history("CVE-A", session=session)

    def test_invalid_json_raises(self):
        session = mock.Mock()
        session.get.return_value = self._resp(200, raise_exc=ValueError("bad"))
        with self.assertRaises(eh.EpssApiError):
            eh.fetch_api_history("CVE-A", session=session)

    def test_backfill_skips_failing_cve(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db_path = Path(tmp.name) / "t.db"
        db.init_db(db_path)
        session = mock.Mock()
        ok = self._resp(200, {"data": [{"cve": "CVE-OK", "time-series":
                        [{"date": "2026-01-01", "epss": "0.2", "percentile": "0.4"}]}]})
        session.get.side_effect = [self._resp(500), ok, ok]  # first CVE fails all retries? no:
        # Simpler: patch fetch to control per-CVE outcome.
        with mock.patch.object(eh, "fetch_api_history",
                               side_effect=[eh.EpssApiError("down"),
                                            [{"score_date": "2026-01-01", "epss": 0.2, "percentile": 0.4}]]):
            added = eh.backfill_api(["CVE-BAD", "CVE-OK"], db_path=db_path, log=lambda *_: None)
        self.assertEqual(added["CVE-BAD"], 0)
        self.assertEqual(added["CVE-OK"], 1)


if __name__ == "__main__":
    unittest.main()
