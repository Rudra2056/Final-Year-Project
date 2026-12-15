"""Tests for epss_client.py. The EPSS file is faked, so no internet is needed."""

import gzip
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import requests

import db
import epss_client

SAMPLE_CSV = (
    "#model_version:v2026.06.15,score_date:2026-12-15T12:00:21Z\n"
    "cve,epss,percentile\n"
    "CVE-2021-44228,0.99999,1.00000\n"
    "CVE-2024-0001,0.00043,0.10500\n"
)


def fake_session(*items):
    """A fake session whose get() returns each item in turn (text -> gzipped 200 response)."""
    results = []
    for item in items:
        if isinstance(item, Exception):
            results.append(item)
        else:
            results.append(mock.Mock(status_code=200, content=gzip.compress(item.encode())))
    session = mock.Mock()
    session.get.side_effect = results
    return session


class TestParse(unittest.TestCase):

    def test_metadata(self):
        meta = epss_client.parse_metadata("#model_version:v2026.06.15,score_date:2026-12-15T12:00:21Z")
        self.assertEqual(meta["model_version"], "v2026.06.15")
        self.assertEqual(meta["score_date"], "2026-12-15T12:00:21Z")   # colons in time kept

    def test_rows(self):
        meta, rows = epss_client.parse_csv(SAMPLE_CSV)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["cve_id"], "CVE-2021-44228")
        self.assertAlmostEqual(rows[0]["epss"], 0.99999)
        self.assertEqual(rows[1]["model_version"], "v2026.06.15")

    def test_broken_line_skipped(self):
        _, rows = epss_client.parse_csv(SAMPLE_CSV + "CVE-2024-0002,not-a-number,0.5\n")
        self.assertEqual(len(rows), 2)

    def test_wrong_columns_rejected(self):
        with self.assertRaises(epss_client.EpssError):
            epss_client.parse_csv("id,score\nCVE-1,0.5\n")


class TestSync(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "test.db"
        patcher = mock.patch("epss_client.time.sleep")
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        self.tmp.cleanup()

    def count(self):
        conn = db.get_connection(self.db_path)
        n = conn.execute("SELECT COUNT(*) FROM epss").fetchone()[0]
        conn.close()
        return n

    def test_saves_scores(self):
        meta, count = epss_client.sync(self.db_path, fake_session(SAMPLE_CSV))
        self.assertEqual(count, 2)
        self.assertEqual(meta["model_version"], "v2026.06.15")

    def test_empty_file_does_not_wipe_table(self):
        epss_client.sync(self.db_path, fake_session(SAMPLE_CSV))
        with self.assertRaises(epss_client.EpssError):
            epss_client.sync(self.db_path, fake_session("cve,epss,percentile\n"))
        self.assertEqual(self.count(), 2)

    def test_not_gzip_raises(self):
        session = mock.Mock()
        session.get.return_value = mock.Mock(status_code=200, content=b"<html>oops</html>")
        with self.assertRaises(epss_client.EpssError):
            epss_client.sync(self.db_path, session)

    def test_retries_then_succeeds(self):
        session = fake_session(requests.Timeout("slow"), SAMPLE_CSV)
        _, count = epss_client.sync(self.db_path, session)
        self.assertEqual(count, 2)
        self.assertEqual(session.get.call_count, 2)

    def test_gives_up_after_max_retries(self):
        session = mock.Mock()
        session.get.return_value = mock.Mock(status_code=503)
        with self.assertRaises(epss_client.EpssError):
            epss_client.sync(self.db_path, session)


if __name__ == "__main__":
    unittest.main()
