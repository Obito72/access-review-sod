#!/usr/bin/env python3
"""Run the whole review cycle offline on the 50 sample identities.

  1. analyze             findings + per-manager recertification packets (read-only)
  2. simulate-decisions  DEMO ONLY: every reviewer accepts the recommendations
  3. plan                change plan from REVOKE decisions, with a SHA-256 hash
  4. apply (no approval) refused
  5. approve             independent approver confirms the plan hash
  6. apply --connector mock   applied to a copy of the exports
  7. analyze again       on the remediated copy: findings drop
  8. verify-audit        hash chain of every step

Usage:  python scripts/demo.py [--out reports/demo]
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from accessreview.cli import main as cli  # noqa: E402

APPROVER = "grc.lead@contoso.com"


def step(title: str) -> None:
    print(f"\n=== {title} " + "=" * max(0, 70 - len(title)), flush=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "reports" / "demo"))
    out = Path(ap.parse_args().out)
    if out.exists():
        shutil.rmtree(out)
    campaign, after = out / "AR-20261201", out / "AR-20261201-after"
    cfg = str(ROOT / "config")

    step("1. Analyze 50 sample identities (Entra ID + AWS IAM) as of 2026-12-01")
    rc = cli(["analyze", "--input", str(ROOT / "data" / "sample"), "--config", cfg, "--out", str(campaign), "--as-of", "2026-12-01"])
    if rc:
        return rc

    step("2. Reviewers record decisions (DEMO: accept every recommendation)")
    cli(["simulate-decisions", "--campaign", str(campaign)])

    step("3. Build the change plan")
    cli(["plan", "--campaign", str(campaign)])

    step("4. Try to apply before approval (must be refused)")
    rc = cli(["apply", "--campaign", str(campaign), "--connector", "mock"])
    assert rc == 2, "apply without approval should be refused"

    step(f"5. Approve as {APPROVER} (independent of every reviewer)")
    digest = json.loads((campaign / "change-plan.json").read_text(encoding="utf-8"))["sha256"]
    cli(["approve", "--campaign", str(campaign), "--config", cfg, "--approver", APPROVER, "--confirm", digest[:8],
         "--comment", "Q4 access review remediation"])

    step("6. Apply to a copy of the exports (mock connector)")
    cli(["apply", "--campaign", str(campaign), "--connector", "mock"])

    step("7. Re-analyze the remediated exports")
    cli(["analyze", "--input", str(campaign / "after"), "--config", cfg, "--out", str(after), "--as-of", "2026-12-01",
         "--campaign-id", "AR-20261201-after"])

    step("8. Verify the audit trail")
    cli(["verify-audit", "--campaign", str(campaign)])

    print(f"\nOpen {campaign / 'index.html'} for the report and {campaign / 'recert'} for the reviewer packets.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
