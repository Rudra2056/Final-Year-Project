"""Tests for nvd_client.py. NVD is faked, so no internet is needed."""

import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

import requests

import db
import nvd_client


def make_vuln(cve_id, score=9.8, version="cvssMetricV31"):
    """Build a minimal NVD-style vulnerability dict."""
    if version == "cvssMetricV2":
        metric = {"type": "Primary", "baseSeverity": "HIGH",
                  "cvssData": {"baseScore": score, "vectorString": "AV:N/AC:L/Au:N/C:P/I:P/A:P"}}
    else:
        metric = {"type": "Primary",
                  "cvssData": {"baseScore": score, "baseSeverity": "CRITICAL",
                               "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}
    return {"cve": {
        "id": cve_id,
        "published": "2024-01-01T00:00:00.000",
        "lastModified": "2024-01-02T00:00:00.000",
        "descriptions": [{"lang": "es", "value": "hola"}, {"lang": "en", "value": "Test bug"}],
        "metrics": {version: [metric]},
    }}


def fake_response(status, payload=None):
    response = mock.Mock()
    response.status_code = status
    response.json.return_value = payload or {}
    response.text = ""
    return response


class TestBuildWindows(unittest.TestCase):

    def test_splits_long_range_into_chunks(self):
        start = datetime(2024, 1, 1)
        end = start + timedelta(days=300)
        windows = nvd_client.build_windows(start, end, max_days=120)
        self.assertEqual(len(windows), 3)
        self.assertEqual(windows[0][0], start)
        self.assertEqual(windows[-1][1], end)
        for (s, e) in windows:
            self.assertLessEqual(e - s, timedelta(days=120))
        for (_, e), (s, _) in zip(windows, windows[1:]):
            self.assertEqual(e, s)   # no gaps between windows

    def test_short_range_is_one_window(self):
        start = datetime(2024, 1, 1)
        windows = nvd_client.build_windows(start, start + timedelta(days=5))
        self.assertEqual(len(windows), 1)


class TestParseCve(unittest.TestCase):

    def test_v31_fields(self):
        row = nvd_client.parse_cve(make_vuln("CVE-2024-0001"))
        self.assertEqual(row["cve_id"], "CVE-2024-0001")
        self.assertEqual(row["description"], "Test bug")   # English one, not Spanish
        self.assertEqual(row["cvss_score"], 9.8)
        self.assertEqual(row["cvss_severity"], "CRITICAL")
        self.assertTrue(row["cvss_vector"].startswith("CVSS:3.1"))

    def test_v2_severity_read_from_outside_cvss_data(self):
        row = nvd_client.parse_cve(make_vuln("CVE-2010-0001", 7.5, "cvssMetricV2"))
        self.assertEqual(row["cvss_score"], 7.5)
        self.assertEqual(row["cvss_severity"], "HIGH")

    def test_no_metrics_gives_none(self):
        vuln = make_vuln("CVE-2024-0002")
        vuln["cve"]["metrics"] = {}
        row = nvd_client.parse_cve(vuln)
        self.assertIsNone(row["cvss_score"])
        self.assertIsNone(row["cvss_severity"])


class TestFetch(unittest.TestCase):

    def setUp(self):
        patcher = mock.patch("nvd_client.time.sleep")   # don't really wait in tests
        self.sleep = patcher.start()
        self.addCleanup(patcher.stop)
        self.start = datetime(2024, 1, 1)
        self.end = datetime(2024, 1, 2)

    def test_follows_pages(self):
        session = mock.Mock()
        session.get.side_effect = [
            fake_response(200, {"totalResults": 3,
                                "vulnerabilities": [make_vuln("CVE-1"), make_vuln("CVE-2")]}),
            fake_response(200, {"totalResults": 3, "vulnerabilities": [make_vuln("CVE-3")]}),
        ]
        ids = [v["cve"]["id"] for v in nvd_client.fetch_cves(self.start, self.end, session=session)]
        self.assertEqual(ids, ["CVE-1", "CVE-2", "CVE-3"])
        second_params = session.get.call_args_list[1].kwargs["params"]
        self.assertEqual(second_params["startIndex"], 2)

    def test_retries_then_succeeds(self):
        session = mock.Mock()
        session.get.side_effect = [
            fake_response(503),
            requests.ConnectionError("down"),
            fake_response(200, {"totalResults": 0, "vulnerabilities": []}),
        ]
        data = nvd_client.fetch_page(session, {})
        self.assertEqual(data["totalResults"], 0)
        self.assertEqual(session.get.call_count, 3)

    def test_gives_up_after_max_retries(self):
        session = mock.Mock()
        session.get.return_value = fake_response(503)
        with self.assertRaises(nvd_client.NvdError):
            nvd_client.fetch_page(session, {})

    def test_bad_request_fails_immediately(self):
        session = mock.Mock()
        session.get.return_value = fake_response(404)
        with self.assertRaises(nvd_client.NvdError):
            nvd_client.fetch_page(session, {})
        self.assertEqual(session.get.call_count, 1)


class TestSave(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "test.db"

    def tearDown(self):
        self.tmp.cleanup()

    def test_sync_saves_and_updates_without_duplicates(self):
        for score in (5.0, 9.8):   # second run changes the score
            session = mock.Mock()
            session.get.return_value = fake_response(
                200, {"totalResults": 1, "vulnerabilities": [make_vuln("CVE-2024-0001", score)]})
            with mock.patch("nvd_client.time.sleep"):
                nvd_client.sync(datetime(2024, 1, 1), datetime(2024, 1, 2),
                                db_path=self.db_path, session=session)

        conn = db.get_connection(self.db_path)
        rows = conn.execute("SELECT * FROM cves").fetchall()
        conn.close()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["cvss_score"], 9.8)


class TestFetchByIds(unittest.TestCase):

    def setUp(self):
        patcher = mock.patch("nvd_client.time.sleep")
        patcher.start()
        self.addCleanup(patcher.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "test.db"

    def tearDown(self):
        self.tmp.cleanup()

    def test_valid_cve_ids(self):
        self.assertTrue(nvd_client.is_valid_cve_id("CVE-2021-44228"))
        self.assertTrue(nvd_client.is_valid_cve_id("CVE-2026-140097"))   # 6-digit IDs exist
        self.assertFalse(nvd_client.is_valid_cve_id("CVE-21-1"))
        self.assertFalse(nvd_client.is_valid_cve_id("cve-2021-44228"))
        self.assertFalse(nvd_client.is_valid_cve_id("CVE-2021-44228; DROP TABLE cves"))

    def test_one_request_per_id_with_cveid_param(self):
        session = mock.Mock()
        session.get.side_effect = [
            fake_response(200, {"totalResults": 1, "vulnerabilities": [make_vuln("CVE-1")]}),
            fake_response(200, {"totalResults": 1, "vulnerabilities": [make_vuln("CVE-2")]}),
        ]
        ids = [v["cve"]["id"] for v in nvd_client.fetch_cves_by_ids(["CVE-1", "CVE-2"], session)]
        self.assertEqual(ids, ["CVE-1", "CVE-2"])
        self.assertEqual(session.get.call_args_list[0].kwargs["params"], {"cveId": "CVE-1"})

    def test_unknown_and_failing_ids_are_skipped_and_reported(self):
        session = mock.Mock()
        session.get.side_effect = [
            fake_response(200, {"totalResults": 0, "vulnerabilities": []}),   # unknown
            fake_response(404),                                               # bad request
            fake_response(200, {"totalResults": 1, "vulnerabilities": [make_vuln("CVE-3")]}),
        ]
        failed = []
        got = list(nvd_client.fetch_cves_by_ids(["CVE-1", "CVE-2", "CVE-3"], session, failed))
        self.assertEqual(len(got), 1)
        self.assertEqual(failed, ["CVE-1", "CVE-2"])

    def test_missing_kev_ids(self):
        db.init_db(self.db_path)
        conn = db.get_connection(self.db_path)
        conn.execute("INSERT INTO cves (cve_id, published, last_modified) VALUES ('CVE-A', 'x', 'x')")
        conn.executemany("INSERT INTO kev (cve_id, date_added) VALUES (?, ?)",
                         [("CVE-A", "2024-01-01"), ("CVE-B", "2024-01-01"), ("CVE-C", "2024-06-01")])
        conn.commit()
        ids = nvd_client.missing_kev_ids(conn)
        conn.close()
        self.assertEqual(ids, ["CVE-C", "CVE-B"])   # newest KEV first, CVE-A already present

    def test_sync_ids_saves(self):
        session = mock.Mock()
        session.get.side_effect = [
            fake_response(200, {"totalResults": 1, "vulnerabilities": [make_vuln("CVE-2024-0001")]}),
            fake_response(200, {"totalResults": 0, "vulnerabilities": []}),
        ]
        saved, failed = nvd_client.sync_ids(["CVE-2024-0001", "CVE-2024-9999"],
                                            db_path=self.db_path, session=session)
        self.assertEqual(saved, 1)
        self.assertEqual(failed, ["CVE-2024-9999"])


if __name__ == "__main__":
    unittest.main()
