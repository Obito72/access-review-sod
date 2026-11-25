"""Command line interface.

  accessreview analyze   --input data/sample --out reports/AR-20261201 --as-of 2026-12-01
  accessreview plan      --campaign reports/AR-20261201
  accessreview approve   --campaign reports/AR-20261201 --approver grc.lead@contoso.com
  accessreview apply     --campaign reports/AR-20261201 --connector script
  accessreview verify-audit --campaign reports/AR-20261201
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__, audit
from .config import ConfigError, load_config
from .connectors import MockConnector, ScriptConnector
from .ingest.entra import ExportError
from .model import SEVERITY_ORDER
from .recommend import REVIEW_COLUMNS
from .util import read_csv, read_json, write_csv
from .workflow import WorkflowError, approve, apply, build_plan, load_plan

EXIT_OK, EXIT_ERROR, EXIT_INVALID, EXIT_THRESHOLD = 0, 1, 2, 3


def _p(*a):
    print(*a, flush=True)


def cmd_analyze(args) -> int:
    from .campaign import analyze

    res = analyze(Path(args.input), Path(args.config), Path(args.out), args.as_of, args.campaign_id)
    s, meta = res["summary"], res["meta"]
    _p(f"Campaign {s['campaign_id']} (as of {s['as_of']})")
    _p(f"  Identities        {s['identities']}  (Entra+AWS {s['identities_by_source']['entra_and_aws']}, "
       f"Entra only {s['identities_by_source']['entra_only']}, AWS only {s['identities_by_source']['aws_only']})")
    _p(f"  Rules             {s['rules_evaluated']} evaluated, {s['rules_triggered']} triggered")
    sev = ", ".join(f"{k} {v}" for k, v in s["findings_by_severity"].items())
    _p(f"  Findings          {s['findings_open']} open ({sev}); {s['findings_excepted']} under approved exception")
    _p(f"  Review lines      {s['review_lines']}: {s['recommend_revoke']} REVOKE, {s['recommend_keep']} KEEP, across {s['reviewers']} reviewers")
    for w in meta["warnings"]:
        _p(f"  warning: {w}")
    _p(f"  Report            {Path(args.out) / 'index.html'}")
    _p(f"  Decision files    {Path(args.out) / 'recert'}/*.csv  (reviewers fill in 'decision')")
    _p("  No access has been changed.")
    if args.fail_on:
        limit = SEVERITY_ORDER[args.fail_on]
        hits = sum(1 for f in res["findings"] if f.status == "open" and SEVERITY_ORDER[f.severity] <= limit)
        if hits:
            _p(f"{hits} open finding(s) at or above '{args.fail_on}' (--fail-on)")
            return EXIT_THRESHOLD
    return EXIT_OK


def cmd_plan(args) -> int:
    doc = build_plan(Path(args.campaign), Path(args.decisions) if args.decisions else None, args.require_complete)
    plan, digest = doc["plan"], doc["sha256"]
    c = plan["counts"]
    _p(f"Change plan for {plan['campaign_id']}: {c['decided']}/{c['lines']} lines decided "
       f"({c['keep']} KEEP, {c['revoke']} REVOKE, {c['pending']} pending, {c['overrides_of_recommendation']} override(s) of the recommendation)")
    for ch in plan["changes"]:
        _p(f"  {ch['change_id']}  {ch['system']:5}  {ch['action']:<36} {ch['subject']} -> {ch['entitlement']}")
    _p(f"Plan hash: {digest}")
    _p("Status: PENDING APPROVAL. Nothing has been changed. An approver must run `accessreview approve`.")
    return EXIT_OK


def cmd_approve(args) -> int:
    plan, digest = load_plan(Path(args.campaign))
    _p(f"Plan {digest} for {plan['campaign_id']}: {len(plan['changes'])} change(s)")
    for ch in plan["changes"]:
        _p(f"  {ch['change_id']}  {ch['action']:<36} {ch['subject']} -> {ch['entitlement']}  (decided by {ch['reviewer']})")
    a = approve(Path(args.campaign), Path(args.config), args.approver, args.confirm, args.reject, args.comment or "")
    _p(f"Plan {a['decision'].upper()} by {a['approver']} at {a['at']}" +
       (f"; valid until {a['expires_at']}" if a["decision"] == "approved" else ""))
    return EXIT_OK


def cmd_apply(args) -> int:
    campaign = Path(args.campaign)
    if args.connector == "script":
        conn = ScriptConnector(Path(args.out) if args.out else campaign / "remediation")
    else:
        meta = read_json(campaign / "campaign.json")
        conn = MockConnector(Path(args.input or meta["input_dir"]), Path(args.out) if args.out else campaign / "after")
    rec = apply(campaign, conn)
    statuses = {}
    for r in rec["results"]:
        statuses[r["status"]] = statuses.get(r["status"], 0) + 1
    _p(f"Applied plan {rec['plan_sha256'][:12]}... approved by {rec['approved_by']} via '{rec['connector']}' connector: "
       + ", ".join(f"{n} {s}" for s, n in statuses.items()))
    _p(f"Output: {conn.out_dir}")
    if args.connector == "script":
        _p("Scripts default to a dry run. Review them, then run with -Execute (PowerShell) or EXECUTE=1 (bash).")
    return EXIT_OK


def cmd_verify(args) -> int:
    ok, problems = audit.verify(Path(args.campaign) / "audit.jsonl")
    if ok:
        _p("Audit log intact: hash chain verified.")
        return EXIT_OK
    for p in problems:
        _p(f"  {p}")
    _p("Audit log FAILED verification.")
    return EXIT_INVALID


def cmd_rules(args) -> int:
    cfg = load_config(Path(args.config))
    for r in cfg.rules:
        state = "" if r.get("enabled", True) else "  (disabled)"
        _p(f"{r['id']:<9} {r['severity']:<9} {r['effect']:<7} {r['name']}{state}")
    _p(f"{len(cfg.rules)} rules, {len(cfg.catalog)} catalog entries, {len(cfg.exceptions)} exceptions")
    return EXIT_OK


def cmd_simulate(args) -> int:
    """DEMO ONLY: fill every decision with the tool's recommendation, as if each reviewer accepted it."""
    folder = Path(args.campaign) / "recert"
    n = 0
    for path in sorted(folder.glob("*.csv")):
        rows = read_csv(path)
        for r in rows:
            if not r.get("decision"):
                r["decision"] = r["recommendation"]
                r["decision_comment"] = "demo: recommendation accepted"
                n += 1
        write_csv(path, rows, REVIEW_COLUMNS)
    _p(f"DEMO: {n} decision(s) filled with the recommendation. In a real campaign, reviewers do this.")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="accessreview", description="Access review and SoD analyzer for Entra ID and AWS IAM")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(dest="command", required=True)

    a = sub.add_parser("analyze", help="run the rules and produce recertification packets (read-only)")
    a.add_argument("--input", required=True, help="folder with the export files")
    a.add_argument("--config", default="config")
    a.add_argument("--out", required=True, help="campaign output folder")
    a.add_argument("--as-of", help="review date YYYY-MM-DD (default: today)")
    a.add_argument("--campaign-id")
    a.add_argument("--fail-on", choices=[s for s in SEVERITY_ORDER if s != "info"],
                   help="exit 3 if any open finding is at or above this severity (for CI/scheduled runs)")
    a.set_defaults(fn=cmd_analyze)

    p = sub.add_parser("plan", help="build a change plan from reviewer decisions")
    p.add_argument("--campaign", required=True)
    p.add_argument("--decisions", help="folder of decision CSVs (default: <campaign>/recert)")
    p.add_argument("--require-complete", action="store_true", help="refuse if any line has no decision")
    p.set_defaults(fn=cmd_plan)

    ap_ = sub.add_parser("approve", help="approve or reject the change plan (human step)")
    ap_.add_argument("--campaign", required=True)
    ap_.add_argument("--config", default="config")
    ap_.add_argument("--approver", required=True, help="approver sign-in name")
    ap_.add_argument("--confirm", help="first 8 characters of the plan hash (otherwise prompted)")
    ap_.add_argument("--reject", action="store_true")
    ap_.add_argument("--comment")
    ap_.set_defaults(fn=cmd_approve)

    x = sub.add_parser("apply", help="carry out an approved plan")
    x.add_argument("--campaign", required=True)
    x.add_argument("--connector", choices=["script", "mock"], default="script")
    x.add_argument("--input", help="mock connector: export folder to copy (default: the analyzed input)")
    x.add_argument("--out")
    x.set_defaults(fn=cmd_apply)

    v = sub.add_parser("verify-audit", help="check the audit log hash chain")
    v.add_argument("--campaign", required=True)
    v.set_defaults(fn=cmd_verify)

    r = sub.add_parser("rules", help="list the rules in the rule file")
    r.add_argument("--config", default="config")
    r.set_defaults(fn=cmd_rules)

    s = sub.add_parser("simulate-decisions", help="DEMO ONLY: accept every recommendation")
    s.add_argument("--campaign", required=True)
    s.set_defaults(fn=cmd_simulate)
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except WorkflowError as exc:
        _p(f"error: {exc}")
        for p in exc.problems:
            _p(f"  - {p}")
        return EXIT_INVALID
    except (ConfigError, ExportError, FileNotFoundError, ValueError) as exc:
        _p(f"error: {exc}")
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
