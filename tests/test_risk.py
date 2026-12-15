"""Tests for timeline.py and risk.py."""

import json
import tempfile
import unittest
from pathlib import Path

import db
import risk
import timeline


def facts(**overrides):
    """Facts for a CVE with nothing known except its publish date; override what you need."""
    base = {
        "cve_id": "CVE-2024-0001", "published": "2024-01-10",
        "cvss_score": None, "cvss_severity": None, "epss": None, "epss_percentile": None,
        "kev_date_added": None, "ransomware": False,
        "edb_count": 0, "msf_count": 0, "edb_first": None, "msf_first": None,
        "exploit_verified": False, "best_msf_rank": 0,
    }
    base.update(overrides)
    return base


WORST_CASE = dict(cvss_score=10.0, cvss_severity="CRITICAL", epss=1.0, epss_percentile=1.0,
                  kev_date_added="2024-01-20", ransomware=True, edb_count=1, edb_first="2024-01-12",
                  exploit_verified=True)


class TestTimeline(unittest.TestCase):

    def test_only_published_is_s0(self):
        tl = timeline.build_timeline(facts())
        self.assertEqual(tl["current_stage"], 0)
        self.assertIsNone(tl["days_to_exploit"])

    def test_all_stages(self):
        tl = timeline.build_timeline(facts(**WORST_CASE))
        self.assertEqual(tl["current_stage"], 3)
        self.assertEqual(tl["stages"][1]["source"], "Exploit-DB")
        self.assertEqual(tl["days_to_exploit"], 2)
        self.assertEqual(tl["days_to_kev"], 10)
        self.assertIsNone(tl["stages"][3]["date"])   # CISA gives no ransomware date

    def test_kev_without_public_exploit_is_s2(self):
        tl = timeline.build_timeline(facts(kev_date_added="2024-02-01"))
        self.assertEqual(tl["current_stage"], 2)
        self.assertFalse(tl["stages"][1]["reached"])

    def test_metasploit_date_is_fallback(self):
        tl = timeline.build_timeline(facts(msf_count=1, msf_first="2024-01-15"))
        self.assertEqual(tl["stages"][1]["date"], "2024-01-15")
        self.assertIn("Metasploit", tl["stages"][1]["source"])

    def test_exploitdb_date_preferred_over_metasploit(self):
        tl = timeline.build_timeline(facts(edb_count=1, edb_first="2024-03-01",
                                           msf_count=1, msf_first="2024-01-15"))
        self.assertEqual(tl["stages"][1]["date"], "2024-03-01")

    def test_exploit_before_publication(self):
        tl = timeline.build_timeline(facts(edb_count=1, edb_first="2024-01-01"))
        self.assertEqual(tl["days_to_exploit"], -9)
        self.assertTrue(tl["exploit_before_publication"])


class TestRiskScore(unittest.TestCase):

    def score(self, **overrides):
        f = facts(**overrides)
        return risk.calculate_risk(f, timeline.build_timeline(f))

    def test_nothing_known_is_zero_low(self):
        r = self.score()
        self.assertEqual(r["score"], 0)
        self.assertEqual(r["band"], "LOW")

    def test_worst_case_is_100_critical(self):
        r = self.score(**WORST_CASE)
        self.assertEqual(r["score"], 100)
        self.assertEqual(r["band"], "CRITICAL")

    def test_every_component_has_a_reason(self):
        r = self.score(**WORST_CASE)
        self.assertEqual(len(r["components"]), 6)
        for c in r["components"]:
            self.assertTrue(c["reason"])
            self.assertLessEqual(c["points"], c["max"])

    def test_high_cvss_alone_is_medium(self):
        # CVSS 9.8 with low EPSS and no exploit/KEV: severe on paper, little evidence
        r = self.score(cvss_score=9.8, cvss_severity="CRITICAL", epss=0.05, epss_percentile=0.92)
        self.assertEqual(r["score"], 40.2)
        self.assertEqual(r["band"], "MEDIUM")

    def test_kev_and_high_epss_beats_higher_cvss(self):
        exploited = self.score(cvss_score=8.1, epss=0.88, epss_percentile=0.99,
                               kev_date_added="2024-01-20")
        paper_only = self.score(cvss_score=9.8, epss=0.05, epss_percentile=0.92)
        self.assertGreater(exploited["score"], paper_only["score"])
        self.assertEqual(exploited["band"], "HIGH")

    def test_unreliable_exploit_gets_no_reliability_points(self):
        r = self.score(msf_count=1, msf_first="2024-02-01", best_msf_rank=300)
        points = {c["factor"]: c["points"] for c in r["components"]}
        self.assertEqual(points["exploit"], 15)
        self.assertEqual(points["exploit_reliable"], 0)

    def test_bands(self):
        self.assertEqual(risk.band_for(75), "CRITICAL")
        self.assertEqual(risk.band_for(74.9), "HIGH")
        self.assertEqual(risk.band_for(50), "HIGH")
        self.assertEqual(risk.band_for(25), "MEDIUM")
        self.assertEqual(risk.band_for(24.9), "LOW")


class TestRebuild(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "test.db"
        db.init_db(self.db_path)
        conn = db.get_connection(self.db_path)
        conn.execute("""INSERT INTO cves (cve_id, published, last_modified, cvss_score, cvss_severity)
                        VALUES ('CVE-2011-2523', '2011-07-03T00:00:00.000', 'x', 9.8, 'CRITICAL')""")
        conn.execute("INSERT INTO epss (cve_id, epss, percentile) VALUES ('CVE-2011-2523', 0.9, 0.99)")
        conn.execute("""INSERT INTO exploits (cve_id, source, ref, published, verified)
                        VALUES ('CVE-2011-2523', 'exploitdb', '17491', '2011-07-05', 1)""")
        conn.execute("""INSERT INTO cves (cve_id, published, last_modified)
                        VALUES ('CVE-2024-0001', '2024-01-01T00:00:00.000', 'x')""")
        conn.commit()
        conn.close()

    def tearDown(self):
        self.tmp.cleanup()

    def test_rebuild_writes_one_row_per_cve(self):
        self.assertEqual(risk.rebuild(self.db_path), 2)
        self.assertEqual(risk.rebuild(self.db_path), 2)   # rebuilding replaces, no duplicates
        conn = db.get_connection(self.db_path)
        row = conn.execute("SELECT * FROM cve_analysis WHERE cve_id='CVE-2011-2523'").fetchone()
        count = conn.execute("SELECT COUNT(*) FROM cve_analysis").fetchone()[0]
        conn.close()
        self.assertEqual(count, 2)
        self.assertEqual(row["current_stage"], 1)
        self.assertEqual(row["s1_date"], "2011-07-05")
        self.assertEqual(row["days_to_exploit"], 2)
        self.assertEqual(row["risk_score"], 39.2 + 18 + 15 + 5)
        self.assertEqual(row["risk_band"], "CRITICAL")
        self.assertEqual(len(json.loads(row["explanation"])), 6)


if __name__ == "__main__":
    unittest.main()
