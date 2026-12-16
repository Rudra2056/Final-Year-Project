"""Tests for exploitation time-gap analysis (timeline_analytics.py)."""

import tempfile
import unittest
from pathlib import Path

import db
import risk
import timeline
import timeline_analytics as ta


def facts_tl(published=None, edb_first=None, kev_date=None, ransomware=False,
             edb_count=0):
    """Build a (facts, timeline) pair without touching the database."""
    facts = {
        "cve_id": "CVE-TEST", "published": published, "cvss_score": 7.0,
        "cvss_severity": "HIGH", "epss": None, "epss_percentile": None,
        "kev_date_added": kev_date, "ransomware": ransomware,
        "edb_count": edb_count or (1 if edb_first else 0), "msf_count": 0,
        "edb_first": edb_first, "msf_first": None,
        "exploit_verified": False, "best_msf_rank": 0,
    }
    return facts, timeline.build_timeline(facts)


class TestGaps(unittest.TestCase):

    def test_normal_gaps_from_example(self):
        # Published Jan 1, exploit Jan 5, KEV Jan 12.
        facts, tl = facts_tl("2026-01-01", "2026-01-05", "2026-01-12")
        g = ta.gaps_for(facts, tl)["gaps"]
        self.assertEqual(g["pub_to_exploit"]["days"], 4)
        self.assertEqual(g["pub_to_kev"]["days"], 11)
        self.assertEqual(g["exploit_to_kev"]["days"], 7)

    def test_missing_dates_are_unknown_not_zero(self):
        facts, tl = facts_tl("2026-01-01")  # no exploit, no KEV
        g = ta.gaps_for(facts, tl)["gaps"]
        self.assertIsNone(g["pub_to_exploit"]["days"])
        self.assertIsNone(g["pub_to_kev"]["days"])
        self.assertIsNone(g["exploit_to_kev"]["days"])
        self.assertEqual(g["pub_to_exploit"]["note"], "Unknown (missing date)")

    def test_same_day(self):
        facts, tl = facts_tl("2026-01-01", "2026-01-01", "2026-01-01")
        g = ta.gaps_for(facts, tl)["gaps"]
        self.assertEqual(g["pub_to_exploit"]["days"], 0)
        self.assertEqual(g["pub_to_exploit"]["note"], "same day")

    def test_exploit_before_publication_is_negative(self):
        facts, tl = facts_tl("2026-01-10", "2026-01-01", "2026-01-20")
        g = ta.gaps_for(facts, tl)["gaps"]
        self.assertEqual(g["pub_to_exploit"]["days"], -9)
        self.assertIn("predates", g["pub_to_exploit"]["note"])
        self.assertEqual(g["pub_to_kev"]["days"], 10)

    def test_kev_without_exploit_leaves_exploit_gaps_unknown(self):
        facts, tl = facts_tl("2026-01-01", None, "2026-01-12")
        g = ta.gaps_for(facts, tl)["gaps"]
        self.assertEqual(g["pub_to_kev"]["days"], 11)
        self.assertIsNone(g["pub_to_exploit"]["days"])
        self.assertIsNone(g["exploit_to_kev"]["days"])

    def test_ransomware_is_flag_only_no_date_invented(self):
        facts, tl = facts_tl("2026-01-01", "2026-01-05", "2026-01-12", ransomware=True)
        res = ta.gaps_for(facts, tl)
        self.assertTrue(res["ransomware"])
        self.assertIsNone(res["events"]["s3"]["date"])  # no date fabricated

    def test_kev_source_names_the_listing_not_exploitation(self):
        facts, tl = facts_tl("2026-01-01", None, "2026-01-12")
        res = ta.gaps_for(facts, tl)
        self.assertEqual(res["events"]["s2"]["source"], "CISA KEV")


class TestSummary(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = Path(self.tmp.name) / "t.db"
        db.init_db(self.db_path)
        conn = db.get_connection(self.db_path)
        with conn:
            # CVE A: pub Jan1, exploit Jan5, KEV Jan12
            conn.execute("""INSERT INTO cves (cve_id, published, last_modified, cvss_score, cvss_severity)
                            VALUES ('CVE-A', '2026-01-01T00:00:00.000', 'x', 9.8, 'CRITICAL')""")
            conn.execute("""INSERT INTO exploits (cve_id, source, ref, title, published, verified)
                            VALUES ('CVE-A', 'exploitdb', '1', 't', '2026-01-05', 1)""")
            conn.execute("""INSERT INTO kev (cve_id, date_added, ransomware_use)
                            VALUES ('CVE-A', '2026-01-12', 0)""")
            # CVE B: pub only (no exploit/KEV) -> all gaps unknown
            conn.execute("""INSERT INTO cves (cve_id, published, last_modified, cvss_score)
                            VALUES ('CVE-B', '2026-02-01T00:00:00.000', 'x', 5.0)""")
        conn.close()
        risk.rebuild(self.db_path)

    def test_analyse_cve(self):
        conn = db.get_connection(self.db_path)
        try:
            res = ta.analyse_cve(conn, "CVE-A")
            none_cve = ta.analyse_cve(conn, "CVE-NOPE")
        finally:
            conn.close()
        self.assertEqual(res["gaps"]["pub_to_exploit"]["days"], 4)
        self.assertEqual(res["gaps"]["exploit_to_kev"]["days"], 7)
        self.assertIsNone(none_cve)

    def test_summary_stats_and_examples(self):
        s = ta.summary(self.db_path)
        self.assertEqual(s["total"], 2)
        self.assertEqual(s["stats"]["pub_to_exploit"]["count"], 1)
        self.assertEqual(s["stats"]["pub_to_exploit"]["median"], 4)
        self.assertEqual(s["stats"]["exploit_to_kev"]["count"], 1)
        # CVE-B contributes no non-null gaps, so it is not an example.
        ids = [e["cve_id"] for e in s["examples"]]
        self.assertIn("CVE-A", ids)
        self.assertNotIn("CVE-B", ids)

    def test_empty_bucket_reports_no_data(self):
        # exploit_to_kev has one value here; check the "no data" path on a fresh gap set.
        empty = ta._collect([None, None])
        self.assertEqual(empty["count"], 0)
        self.assertIsNone(empty["median"])


if __name__ == "__main__":
    unittest.main()
