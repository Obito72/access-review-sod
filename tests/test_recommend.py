"""Recommendations and reviewer routing."""
import unittest

from helpers import CampaignTestCase


class Recommendations(CampaignTestCase):
    def setUp(self):
        super().setUp()
        self.result = self.run_analyze()
        self.lines = self.result["lines"]

    def line(self, who, entitlement):
        hits = [l for l in self.lines if l.identity.startswith(who) and l.entitlement_name == entitlement]
        self.assertEqual(len(hits), 1, f"{who} / {entitlement}")
        return hits[0]

    def test_only_keep_or_revoke(self):
        self.assertEqual({l.recommendation for l in self.lines}, {"KEEP", "REVOKE"})
        s = self.result["summary"]
        self.assertEqual(s["recommend_revoke"] + s["recommend_keep"], s["review_lines"])

    def test_every_revoke_is_backed_by_an_open_revoke_finding(self):
        backed = {eid for f in self.result["findings"] if f.status == "open" and f.effect == "revoke" for eid in f.entitlement_ids}
        for l in self.lines:
            if l.recommendation == "REVOKE":
                self.assertIn(l.eid, backed, l.review_id)

    def test_sod_revokes_one_side_only(self):
        self.assertEqual(self.line("lena.vogel", "SAP ERP/AP.Payment.Approve").recommendation, "REVOKE")
        self.assertEqual(self.line("lena.vogel", "SAP ERP/AP.Vendor.Maintain").recommendation, "KEEP")
        # auto side: CAB membership is rarer in Engineering than Prod-Deployers
        self.assertEqual(self.line("hannah.kim", "SG-CAB-Approvers").recommendation, "REVOKE")
        self.assertEqual(self.line("hannah.kim", "Prod-Deployers").recommendation, "KEEP")
        # explicit left side: the grant-access duty goes
        self.assertEqual(self.line("ruby.evans", "IAMFullAccess").recommendation, "REVOKE")
        self.assertEqual(self.line("ruby.evans", "Auditors").recommendation, "KEEP")

    def test_exception_keeps_access_with_reason(self):
        l = self.line("priya.nair", "SAP ERP/AP.Payment.Approve")
        self.assertEqual(l.recommendation, "KEEP")
        self.assertIn("EXC-2026-014", l.reason)

    def test_flags_keep_access_but_carry_remediation(self):
        l = self.line("mia.jensen", "Helpdesk Administrator")
        self.assertEqual(l.recommendation, "KEEP")
        self.assertEqual(l.risk, "critical")
        self.assertIn("Register MFA", l.reason)

    def test_dormant_account_recommends_disable(self):
        l = self.line("emma.rossi", "Entra ID sign-in")
        self.assertEqual((l.recommendation, l.revoke_action), ("REVOKE", "Disable account and revoke sessions"))

    def test_leaver_everything_revoked_including_aws(self):
        paul = [l for l in self.lines if l.identity.startswith("paul.reed")]
        self.assertTrue(paul)
        self.assertTrue(all(l.recommendation == "REVOKE" for l in paul))
        self.assertIn("aws", {l.system for l in paul})

    def test_routing(self):
        self.assertEqual(self.line("tom.becker", "SAP ERP/AP.Vendor.Maintain").reviewer, "priya.nair@contoso.com")
        # manager disabled, no manager, and orphan -> fallback reviewer
        self.assertEqual(self.line("george.hall", "SG-HR").reviewer, "iam-governance@contoso.com")
        self.assertEqual(self.line("olivia.hart", "SG-Executive").reviewer, "iam-governance@contoso.com")
        self.assertEqual(self.line("svc-legacy-backup", "AmazonS3FullAccess").reviewer, "iam-governance@contoso.com")
        # guests are reviewed by their sponsor
        self.assertEqual(self.line("sakura.ito", "SG-Finance-Payroll").reviewer, "daniel.reyes@contoso.com")
        # nobody reviews their own access
        for l in self.lines:
            self.assertNotEqual(l.reviewer.lower(), l.identity.lower())

    def test_reports_written(self):
        c = self.campaign
        for f in ("index.html", "findings.csv", "findings.json", "summary.json", "review-lines.json", "campaign.json", "audit.jsonl"):
            self.assertTrue((c / f).exists(), f)
        csvs = sorted(p.stem for p in (c / "recert").glob("*.csv"))
        self.assertEqual(len(csvs), self.result["summary"]["reviewers"])
        self.assertIn("iam-governance-contoso-com", csvs)
        html = (c / "recert" / "laura-bennett-contoso-com.html").read_text(encoding="utf-8")
        self.assertIn("david.cho@contoso.com", html)
        self.assertNotIn("<script", (c / "index.html").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
