"""All 15 rules against the 50 sample identities: each rule must flag exactly the planted
identities (no misses, no false positives), and the near misses must stay clean."""
import unittest

from helpers import CampaignTestCase

EXPECTED = {
    "DORM-001": {"emma.rossi", "julia.santos"},
    "DORM-002": {"ella.wright"},
    "DORM-003": {"sam.taylor", "max.huber"},
    "PRIV-001": {"david.cho", "felix.wagner"},
    "PRIV-002": {"raj.patel"},
    "PRIV-003": {"david.cho", "ruby.evans", "svc-legacy-backup", "contractor-tmp"},
    "PRIV-004": {"mia.jensen", "ethan.brooks", "contractor-tmp"},
    "PRIV-005": {"kai.mendes", "maya.singh"},
    "PRIV-006": {"jordan.miller", "sakura.ito"},
    "LIFE-001": {"victor.lang", "paul.reed"},
    "LIFE-002": {"svc-legacy-backup", "contractor-tmp"},
    "LIFE-003": {"olivia.hart", "george.hall"},
    "SOD-001": {"lena.vogel"},          # priya.nair is under a valid exception
    "SOD-002": {"hannah.kim"},
    "SOD-003": {"ruby.evans"},
}


class SampleDatasetRules(CampaignTestCase):
    def setUp(self):
        super().setUp()
        self.result = self.run_analyze()
        self.found = self.by_rule(self.result)

    def test_fifty_identities_loaded_and_correlated(self):
        s = self.result["summary"]
        self.assertEqual(s["identities"], 50)
        self.assertEqual(s["identities_by_source"], {"entra_and_aws": 18, "entra_only": 30, "aws_only": 2})
        corr = self.result["meta"]["correlation"]
        self.assertEqual(corr["ryan.cole"], "username")
        self.assertEqual(corr["hannah.kim"], "tag:employeeId")
        self.assertEqual(corr["david.cho"], "tag:email")
        self.assertEqual(corr["svc-legacy-backup"], "unmatched")

    def test_fifteen_rules_all_triggered(self):
        self.assertEqual(self.result["summary"]["rules_evaluated"], 15)
        self.assertEqual(set(self.found), set(EXPECTED))

    def test_each_rule_flags_exactly_the_expected_identities(self):
        for rule_id, expected in EXPECTED.items():
            with self.subTest(rule=rule_id):
                self.assertEqual(self.found.get(rule_id, set()), expected)

    def test_near_misses_not_flagged(self):
        flagged = set().union(*self.found.values())
        # 85 days idle vs 90-day limit; PIM-eligible Global Admin; key used 60 days ago
        for clean in ("noah.fischer", "chloe.martin", "leo.zhang", "ben.okafor", "lucas.silva", "ava.thompson"):
            self.assertNotIn(clean, flagged, clean)

    def test_exception_handling(self):
        excepted = [f for f in self.result["findings"] if f.status == "excepted"]
        self.assertEqual([(f.rule_id, f.identity_key, f.exception_id) for f in excepted],
                         [("SOD-001", "priya.nair@contoso.com", "EXC-2026-014")])
        self.assertTrue(any("EXC-2026-009" in w and "expired" in w for w in self.result["meta"]["warnings"]))

    def test_rule_can_be_disabled(self):
        import json
        path = self.config / "rules.json"
        doc = json.loads(path.read_text(encoding="utf-8"))
        for r in doc["rules"]:
            if r["id"] == "PRIV-005":
                r["enabled"] = False
        path.write_text(json.dumps(doc), encoding="utf-8")
        res = self.run_analyze(out=self.tmp / "c2")
        self.assertNotIn("PRIV-005", self.by_rule(res))
        self.assertEqual(res["summary"]["rules_evaluated"], 14)

    def test_threshold_comes_from_rule_file(self):
        import json
        path = self.config / "rules.json"
        doc = json.loads(path.read_text(encoding="utf-8"))
        for r in doc["rules"]:
            if r["id"] == "DORM-001":
                r["params"]["days"] = 80     # now noah.fischer (85 days) is dormant too
        path.write_text(json.dumps(doc), encoding="utf-8")
        res = self.run_analyze(out=self.tmp / "c2")
        self.assertIn("noah.fischer", self.by_rule(res)["DORM-001"])


if __name__ == "__main__":
    unittest.main()
