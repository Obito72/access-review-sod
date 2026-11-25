"""Human approval gate: decisions -> plan -> approve -> apply."""
import json
import unittest
from datetime import datetime, timedelta, timezone

from helpers import CampaignTestCase

from accessreview import audit
from accessreview.cli import main as cli
from accessreview.connectors import MockConnector, ScriptConnector
from accessreview.recommend import REVIEW_COLUMNS
from accessreview.util import read_csv, write_csv
from accessreview.workflow import WorkflowError, apply, approve, build_plan

APPROVER = "grc.lead@contoso.com"


class Workflow(CampaignTestCase):
    def setUp(self):
        super().setUp()
        self.run_analyze()
        self.recert = self.campaign / "recert"

    # helpers ----------------------------------------------------------------
    def decide(self, fn):
        """fn(row) -> (decision, comment) or None to leave the row pending."""
        for path in self.recert.glob("*.csv"):
            rows = read_csv(path)
            for r in rows:
                d = fn(r)
                if d:
                    r["decision"], r["decision_comment"] = d
            write_csv(path, rows, REVIEW_COLUMNS)

    def accept_all(self):
        self.decide(lambda r: (r["recommendation"], ""))

    def plan_and_approve(self):
        doc = build_plan(self.campaign)
        approve(self.campaign, self.config, APPROVER, confirm=doc["sha256"][:8])
        return doc

    # plan -------------------------------------------------------------------
    def test_nothing_planned_without_decisions(self):
        doc = build_plan(self.campaign)
        self.assertEqual(doc["plan"]["changes"], [])
        self.assertEqual(doc["plan"]["counts"]["pending"], doc["plan"]["counts"]["lines"])
        with self.assertRaises(WorkflowError):
            approve(self.campaign, self.config, APPROVER, confirm=doc["sha256"][:8])

    def test_only_reviewer_revokes_become_changes(self):
        self.accept_all()
        plan = build_plan(self.campaign)["plan"]
        revokes = sum(1 for p in self.recert.glob("*.csv") for r in read_csv(p) if r["decision"] == "REVOKE")
        self.assertEqual(len(plan["changes"]), revokes)
        self.assertEqual(plan["counts"]["pending"], 0)

    def test_pending_lines_and_require_complete(self):
        self.decide(lambda r: ("REVOKE", "") if r["identity"].startswith("victor.lang") else None)
        plan = build_plan(self.campaign)["plan"]
        self.assertEqual({c["subject"] for c in plan["changes"]}, {"victor.lang@contoso.com"})
        with self.assertRaises(WorkflowError):
            build_plan(self.campaign, require_complete=True)

    def test_keep_against_revoke_needs_justification(self):
        self.decide(lambda r: ("KEEP", "") if r["recommendation"] == "REVOKE" else None)
        with self.assertRaises(WorkflowError) as ctx:
            build_plan(self.campaign)
        self.assertTrue(any("justification" in p for p in ctx.exception.problems))
        self.decide(lambda r: ("KEEP", "Needed for Q1 migration, ticket CHG-1042") if r["recommendation"] == "REVOKE" else None)
        plan = build_plan(self.campaign)["plan"]
        self.assertEqual(plan["changes"], [])
        self.assertGreater(plan["counts"]["overrides_of_recommendation"], 0)

    def test_invalid_decision_and_tampered_rows_rejected(self):
        path = self.recert / "laura-bennett-contoso-com.csv"
        rows = read_csv(path)
        rows[0]["decision"] = "maybe"
        rows[1]["decision"] = "REVOKE"
        rows[1]["entitlement"] = "Something Else"
        rows[2]["decision"] = "REVOKE"
        rows[2]["reviewer"] = "someone@contoso.com"
        write_csv(path, rows, REVIEW_COLUMNS)
        with self.assertRaises(WorkflowError) as ctx:
            build_plan(self.campaign)
        text = " ".join(ctx.exception.problems)
        self.assertIn("KEEP or REVOKE", text)
        self.assertIn("edited", text)
        self.assertIn("belongs to", text)
        self.assertFalse((self.campaign / "change-plan.json").exists())

    # approve ----------------------------------------------------------------
    def test_four_eyes(self):
        self.accept_all()
        doc = build_plan(self.campaign)
        h = doc["sha256"][:8]
        # fatima.ali is an authorised approver but decided lines in this plan (ruby.evans)
        with self.assertRaises(WorkflowError) as ctx:
            approve(self.campaign, self.config, "fatima.ali@contoso.com", confirm=h)
        self.assertIn("four-eyes", " ".join(ctx.exception.problems))
        with self.assertRaises(WorkflowError):
            approve(self.campaign, self.config, "random.person@contoso.com", confirm=h)   # not in approvers list
        with self.assertRaises(WorkflowError):
            approve(self.campaign, self.config, APPROVER, confirm="deadbeef")            # wrong hash
        self.assertFalse((self.campaign / "approval.json").exists())

    def test_approver_cannot_approve_own_access_change(self):
        self.decide(lambda r: ("REVOKE", "") if r["identity"].startswith("ruby.evans") and r["entitlement"] == "IAMFullAccess" else None)
        doc = build_plan(self.campaign)
        # ruby is the subject; make her an approver to prove the subject check
        s = json.loads((self.config / "settings.json").read_text(encoding="utf-8"))
        with self.assertRaises(WorkflowError):
            approve(self.campaign, self.config, "ruby.evans@contoso.com", confirm=doc["sha256"][:8])
        self.assertNotIn("ruby.evans@contoso.com", s["approvers"])

    def test_interactive_prompt(self):
        self.accept_all()
        doc = build_plan(self.campaign)
        a = approve(self.campaign, self.config, APPROVER, prompt=lambda _: doc["sha256"][:8])
        self.assertEqual(a["decision"], "approved")

    def test_settings_change_after_analysis_blocks_approval(self):
        self.accept_all()
        doc = build_plan(self.campaign)
        s = json.loads((self.config / "settings.json").read_text(encoding="utf-8"))
        s["approvers"].append("me@contoso.com")
        (self.config / "settings.json").write_text(json.dumps(s), encoding="utf-8")
        with self.assertRaises(WorkflowError):
            approve(self.campaign, self.config, "me@contoso.com", confirm=doc["sha256"][:8])

    # apply ------------------------------------------------------------------
    def test_apply_requires_approval(self):
        self.accept_all()
        build_plan(self.campaign)
        with self.assertRaises(WorkflowError):
            apply(self.campaign, ScriptConnector(self.tmp / "out"))
        self.assertFalse((self.tmp / "out").exists())

    def test_rejected_plan_not_applied(self):
        self.accept_all()
        doc = build_plan(self.campaign)
        approve(self.campaign, self.config, APPROVER, confirm=doc["sha256"][:8], reject=True, comment="needs rework")
        with self.assertRaises(WorkflowError):
            apply(self.campaign, ScriptConnector(self.tmp / "out"))

    def test_plan_edited_after_approval_is_refused(self):
        self.accept_all()
        self.plan_and_approve()
        path = self.campaign / "change-plan.json"
        doc = json.loads(path.read_text(encoding="utf-8"))
        doc["plan"]["changes"][0]["target"]["account_name"] = "someone-else"
        path.write_text(json.dumps(doc), encoding="utf-8")
        with self.assertRaises(WorkflowError) as ctx:
            apply(self.campaign, ScriptConnector(self.tmp / "out"))
        self.assertIn("modified", str(ctx.exception))

    def test_replanning_invalidates_approval(self):
        self.accept_all()
        self.plan_and_approve()
        self.decide(lambda r: ("KEEP", "business need confirmed") if r["identity"].startswith("maya.singh") else None)
        build_plan(self.campaign)
        with self.assertRaises(WorkflowError) as ctx:
            apply(self.campaign, ScriptConnector(self.tmp / "out"))
        self.assertIn("different version", str(ctx.exception))

    def test_expired_approval(self):
        self.accept_all()
        self.plan_and_approve()
        path = self.campaign / "approval.json"
        a = json.loads(path.read_text(encoding="utf-8"))
        a["expires_at"] = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
        path.write_text(json.dumps(a), encoding="utf-8")
        with self.assertRaises(WorkflowError):
            apply(self.campaign, ScriptConnector(self.tmp / "out"))

    def test_mock_apply_closes_findings_and_runs_once(self):
        self.accept_all()
        self.plan_and_approve()
        after = self.tmp / "after"
        rec = apply(self.campaign, MockConnector(self.data, after))
        self.assertTrue(rec["results"])
        self.assertTrue(all(r["status"] == "applied" for r in rec["results"]))
        with self.assertRaises(WorkflowError):
            apply(self.campaign, MockConnector(self.data, after))
        with self.assertRaises(WorkflowError):
            build_plan(self.campaign)
        # Originals untouched
        self.assertIn("IAMFullAccess", (self.data / "aws_authorization_details.json").read_text(encoding="utf-8"))
        res = self.run_analyze(data=after, out=self.tmp / "c2")
        found = self.by_rule(res)
        for closed in ("SOD-001", "SOD-002", "SOD-003", "PRIV-001", "PRIV-003", "PRIV-006", "DORM-001",
                       "DORM-002", "DORM-003", "LIFE-002"):
            self.assertNotIn(closed, found, closed)
        # flag-only rules stay open until remediated outside the review
        self.assertIn("PRIV-004", found)
        self.assertLess(res["summary"]["findings_open"], 28 / 2)

    def test_script_connector(self):
        self.accept_all()
        doc = self.plan_and_approve()
        out = self.tmp / "remediation"
        apply(self.campaign, ScriptConnector(out))
        ps = (out / "entra-remediation.ps1").read_text(encoding="utf-8")
        sh = (out / "aws-remediation.sh").read_text(encoding="utf-8")
        for text in (ps, sh):
            self.assertIn(doc["sha256"], text)
            self.assertIn(APPROVER, text)
        self.assertIn("param([switch]$Execute)", ps)
        self.assertIn("Remove-MgUserAppRoleAssignment", ps)
        self.assertIn("Update-MgUser", ps)
        self.assertIn('EXECUTE="${EXECUTE:-0}"', sh)
        self.assertIn("aws iam detach-user-policy --user-name ruby.evans --policy-arn arn:aws:iam::aws:policy/IAMFullAccess", sh)
        self.assertIn("update-access-key", sh)

    def test_script_dry_run_by_default(self):
        import shutil
        import subprocess
        import os
        if os.name == "nt" or not shutil.which("bash"):
            self.skipTest("needs a POSIX bash")
        self.accept_all()
        self.plan_and_approve()
        out = self.tmp / "remediation"
        apply(self.campaign, ScriptConnector(out))
        # A fake `aws` on PATH that fails loudly: a dry run must never call it.
        fake = self.tmp / "bin"
        fake.mkdir()
        (fake / "aws").write_text("#!/bin/sh\necho CALLED >&2\nexit 99\n", encoding="utf-8")
        (fake / "aws").chmod(0o755)
        import os
        env = {"PATH": f"{fake}{os.pathsep}/usr/bin{os.pathsep}/bin"}
        p = subprocess.run([shutil.which("bash"), str(out / "aws-remediation.sh")], capture_output=True, text=True, env=env)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("[dry-run]", p.stdout)
        self.assertNotIn("CALLED", p.stderr)
        # and with EXECUTE=1 it really does call the CLI
        p = subprocess.run([shutil.which("bash"), str(out / "aws-remediation.sh")], capture_output=True, text=True,
                           env={**env, "EXECUTE": "1"})
        self.assertIn("CALLED", p.stderr)
        self.assertIn("FAILED", p.stderr)

    # audit ------------------------------------------------------------------
    def test_audit_chain_and_tamper_detection(self):
        self.accept_all()
        self.plan_and_approve()
        apply(self.campaign, ScriptConnector(self.tmp / "out"))
        log = self.campaign / "audit.jsonl"
        ok, problems = audit.verify(log)
        self.assertTrue(ok, problems)
        events = [json.loads(l)["event"] for l in log.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(events, ["analyze", "plan", "approved", "apply"])
        lines = log.read_text(encoding="utf-8").splitlines()
        e = json.loads(lines[2]); e["actor"] = "someone.else@contoso.com"; lines[2] = json.dumps(e)
        log.write_text("\n".join(lines) + "\n", encoding="utf-8")
        ok, problems = audit.verify(log)
        self.assertFalse(ok)
        self.assertEqual(cli(["verify-audit", "--campaign", str(self.campaign)]), 2)


class CommandLine(CampaignTestCase):
    def test_end_to_end_cli(self):
        c = str(self.campaign)
        self.assertEqual(cli(["analyze", "--input", str(self.data), "--config", str(self.config), "--out", c, "--as-of", "2026-12-01"]), 0)
        self.assertEqual(cli(["analyze", "--input", str(self.data), "--config", str(self.config), "--out", c,
                              "--as-of", "2026-12-01", "--fail-on", "critical"]), 3)
        self.assertEqual(cli(["simulate-decisions", "--campaign", c]), 0)
        self.assertEqual(cli(["plan", "--campaign", c]), 0)
        self.assertEqual(cli(["apply", "--campaign", c]), 2)          # not approved
        h = json.loads((self.campaign / "change-plan.json").read_text(encoding="utf-8"))["sha256"][:8]
        self.assertEqual(cli(["approve", "--campaign", c, "--config", str(self.config), "--approver", APPROVER, "--confirm", h]), 0)
        self.assertEqual(cli(["apply", "--campaign", c, "--connector", "script"]), 0)
        self.assertEqual(cli(["verify-audit", "--campaign", c]), 0)
        self.assertEqual(cli(["rules", "--config", str(self.config)]), 0)


if __name__ == "__main__":
    unittest.main()
