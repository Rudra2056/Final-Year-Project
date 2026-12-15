"""Tests for kev_client.py. The KEV feed is faked, so no internet is needed."""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

import requests

import db
import kev_client


def make_item(cve_id, ransomware="Unknown", date_added="2024-01-10"):
    return {
        "cveID": cve_id,
        "vendorProject": "Acme",
        "product": "Widget",
        "vulnerabilityName": "Acme Widget RCE",
        "dateAdded": date_added,
        "shortDescription": "Remote code execution.",
        "requiredAction": "Apply updates.",
        "dueDate": "2024-01-31",
        "knownRansomwareCampaignUse": ransomware,
        "notes": "",
        "cwes": ["CWE-78", "CWE-20"],
    }


def fake_session(*payloads_or_errors):
    """A fake requests session whose get() returns each item in turn."""
    results = []
    for item in payloads_or_errors:
        if isinstance(item, Exception):
            results.append(item)
        else:
            response = mock.Mock(status_code=200)
            response.json.return_value = item
            results.append(response)
    session = mock.Mock()
    session.get.side_effect = results
    return session


class TestParseEntry(unittest.TestCase):

    def test_fields(self):
        row = kev_client.parse_entry(make_item("CVE-2024-0001", ransomware="Known"))
        self.assertEqual(row["cve_id"], "CVE-2024-0001")
        self.assertEqual(row["date_added"], "2024-01-10")
        self.assertEqual(row["ransomware_use"], 1)
        self.assertEqual(row["cwes"], "CWE-78,CWE-20")

    def test_unknown_ransomware_is_zero(self):
        row = kev_client.parse_entry(make_item("CVE-2024-0001"))
        self.assertEqual(row["ransomware_use"], 0)

    def test_missing_cwes(self):
        item = make_item("CVE-2024-0001")
        del item["cwes"]
        self.assertEqual(kev_client.parse_entry(item)["cwes"], "")


class TestSync(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "test.db"
        patcher = mock.patch("kev_client.time.sleep")
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        self.tmp.cleanup()

    def kev_ids(self):
        conn = db.get_connection(self.db_path)
        ids = [r["cve_id"] for r in conn.execute("SELECT cve_id FROM kev ORDER BY cve_id")]
        conn.close()
        return ids

    def test_saves_entries(self):
        feed = {"catalogVersion": "2024.01.10",
                "vulnerabilities": [make_item("CVE-2024-0001"), make_item("CVE-2024-0002")]}
        version, count = kev_client.sync(self.db_path, fake_session(feed))
        self.assertEqual(version, "2024.01.10")
        self.assertEqual(count, 2)

    def test_second_sync_replaces_old_list(self):
        kev_client.sync(self.db_path, fake_session(
            {"vulnerabilities": [make_item("CVE-2024-0001"), make_item("CVE-2024-0002")]}))
        kev_client.sync(self.db_path, fake_session(
            {"vulnerabilities": [make_item("CVE-2024-0002"), make_item("CVE-2024-0003")]}))
        self.assertEqual(self.kev_ids(), ["CVE-2024-0002", "CVE-2024-0003"])

    def test_empty_feed_does_not_wipe_table(self):
        kev_client.sync(self.db_path, fake_session({"vulnerabilities": [make_item("CVE-2024-0001")]}))
        with self.assertRaises(kev_client.KevError):
            kev_client.sync(self.db_path, fake_session({"vulnerabilities": []}))
        self.assertEqual(self.kev_ids(), ["CVE-2024-0001"])

    def test_duplicate_in_feed_is_ignored(self):
        feed = {"vulnerabilities": [make_item("CVE-2024-0001"), make_item("CVE-2024-0001")]}
        _, count = kev_client.sync(self.db_path, fake_session(feed))
        self.assertEqual(count, 1)

    def test_retries_network_error(self):
        session = fake_session(requests.ConnectionError("down"),
                               {"vulnerabilities": [make_item("CVE-2024-0001")]})
        _, count = kev_client.sync(self.db_path, session)
        self.assertEqual(count, 1)
        self.assertEqual(session.get.call_count, 2)

    def test_gives_up_after_max_retries(self):
        session = mock.Mock()
        session.get.side_effect = requests.ConnectionError("down")
        with self.assertRaises(kev_client.KevError):
            kev_client.sync(self.db_path, session)


if __name__ == "__main__":
    unittest.main()
