"""Tests for remediation management (remediation.py)."""

import tempfile
import unittest
from pathlib import Path

import config
import db
import remediation as rem

HOST = "192.168.56.101"
CVE = "CVE-2011-2523"


class TestRemediation(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = Path(self.tmp.name) / "t.db"
        db.init_db(self.db_path)

    def test_open_creates_item_and_history(self):
        r = rem.open_item(CVE, HOST, 21, db_path=self.db_path)
        self.assertEqual(r["status"], "Open")
        h = rem.history(CVE, HOST, 21, self.db_path)
        self.assertEqual(len(h), 1)
        self.assertEqual(h[0]["new_status"], "Open")

    def test_open_is_idempotent(self):
        rem.open_item(CVE, HOST, 21, db_path=self.db_path)
        rem.open_item(CVE, HOST, 21, db_path=self.db_path)
        self.assertEqual(len(rem.list_items(db_path=self.db_path)), 1)

    def test_status_change_records_history(self):
        rem.open_item(CVE, HOST, 21, db_path=self.db_path)
        rem.set_status(CVE, HOST, 21, "In progress", note="patching", db_path=self.db_path)
        r = rem.set_status(CVE, HOST, 21, "Resolved", note="verified by rescan", db_path=self.db_path)
        self.assertEqual(r["status"], "Resolved")
        h = rem.history(CVE, HOST, 21, self.db_path)
        self.assertEqual([x["new_status"] for x in h], ["Open", "In progress", "Resolved"])
        self.assertEqual(h[-1]["old_status"], "In progress")

    def test_invalid_status_rejected(self):
        with self.assertRaises(ValueError):
            rem.set_status(CVE, HOST, 21, "Totally Fixed", db_path=self.db_path)

    def test_all_configured_statuses_accepted(self):
        for s in config.REMEDIATION_STATUSES:
            r = rem.set_status(CVE, HOST, 21, s, db_path=self.db_path)
            self.assertEqual(r["status"], s)

    def test_set_status_creates_item_if_missing(self):
        # No prior open_item call.
        r = rem.set_status(CVE, HOST, 80, "Under review", db_path=self.db_path)
        self.assertEqual(r["status"], "Under review")
        # history has the implicit open plus the change.
        self.assertGreaterEqual(len(rem.history(CVE, HOST, 80, self.db_path)), 2)

    def test_resolution_is_explicit_not_automatic(self):
        # Opening and then "rescanning" (which this module never does) must not
        # move an item to Resolved on its own. Only an explicit call resolves it.
        rem.open_item(CVE, HOST, 21, db_path=self.db_path)
        r = rem.get(CVE, HOST, 21, self.db_path)
        self.assertEqual(r["status"], "Open")  # still open; nothing auto-resolved it
        rem.set_status(CVE, HOST, 21, "Resolved", db_path=self.db_path)
        self.assertEqual(rem.get(CVE, HOST, 21, self.db_path)["status"], "Resolved")

    def test_summary_counts_all_statuses(self):
        rem.set_status(CVE, HOST, 21, "Mitigated", db_path=self.db_path)
        s = rem.summary(self.db_path)
        self.assertEqual(s["Mitigated"], 1)
        self.assertEqual(s["Open"], 0)
        self.assertEqual(set(s), set(config.REMEDIATION_STATUSES))

    def test_priority_from_risk_and_confidence(self):
        self.assertEqual(rem.priority_for(90, "confirmed"), "P1")   # CRITICAL
        self.assertEqual(rem.priority_for(60, "confirmed"), "P2")   # HIGH
        # Unverified drops one level: HIGH -> P3 instead of P2.
        self.assertEqual(rem.priority_for(60, "possible"), "P3")
        self.assertEqual(rem.priority_for(10, "possible"), "P4")   # LOW, floor at P4


class TestAdvisoryRefs(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = Path(self.tmp.name) / "t.db"
        db.init_db(self.db_path)
        conn = db.get_connection(self.db_path)
        with conn:
            conn.execute("""INSERT INTO kev (cve_id, date_added, required_action, ransomware_use)
                            VALUES (?, '2021-11-03', 'Apply updates per vendor instructions.', 0)""", (CVE,))
            conn.execute("""INSERT INTO exploits (cve_id, source, ref, published, url)
                            VALUES (?, 'exploitdb', '17491', '2011-07-05',
                                    'https://www.exploit-db.com/exploits/17491')""", (CVE,))
        conn.close()

    def test_refs_include_authoritative_links_only(self):
        refs = rem.advisory_refs(CVE, self.db_path)
        sources = {r["source"] for r in refs}
        self.assertIn("NVD", sources)
        self.assertIn("CISA KEV", sources)
        nvd = next(r for r in refs if r["source"] == "NVD")
        self.assertTrue(nvd["url"].endswith(CVE))
        self.assertEqual(nvd["kind"], "authoritative")

    def test_refs_do_not_fabricate_patch_versions(self):
        refs = rem.advisory_refs(CVE, self.db_path)
        blob = " ".join((r.get("detail") or "") for r in refs).lower()
        # No invented "patched version X.Y.Z" claims; vendor guidance is deferred to the vendor.
        self.assertIn("does not assert a specific patch version", blob)
        vendor = next(r for r in refs if r["source"] == "Vendor advisory")
        self.assertIsNone(vendor["url"])   # we do not invent a vendor URL

    def test_refs_without_kev(self):
        refs = rem.advisory_refs("CVE-2099-0001", self.db_path)   # unknown CVE
        self.assertTrue(any(r["source"] == "NVD" for r in refs))
        self.assertFalse(any(r["source"] == "CISA KEV" for r in refs))


if __name__ == "__main__":
    unittest.main()
