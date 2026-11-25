"""Human-in-the-loop remediation: decisions -> change plan -> approval -> apply.

Nothing in this module changes access on its own initiative:
  * `plan` only includes lines a reviewer explicitly marked REVOKE;
  * `approve` must be run by a named approver who is not a reviewer or subject of any change,
    and who confirms by typing the first 8 characters of the plan hash;
  * `apply` refuses to run without a matching, unexpired approval, and runs at most once.
"""
from __future__ import annotations

import getpass
from datetime import datetime, timedelta
from pathlib import Path

from . import audit
from .config import load_config
from .util import UTC, canonical_json, now_iso, parse_dt, read_csv, read_json, sha256_file, sha256_text, write_json

PLAN_FILE = "change-plan.json"
APPROVAL_FILE = "approval.json"
APPLIED_FILE = "applied.json"
VALID_DECISIONS = {"KEEP", "REVOKE"}


class WorkflowError(RuntimeError):
    def __init__(self, message: str, problems: list[str] | None = None):
        super().__init__(message)
        self.problems = problems or []


def _actor() -> str:
    try:
        return getpass.getuser()
    except Exception:  # pragma: no cover
        return "unknown"


# --------------------------------------------------------------------------- plan

def build_plan(campaign: Path, decisions_dir: Path | None = None, require_complete: bool = False) -> dict:
    if (campaign / APPLIED_FILE).exists():
        raise WorkflowError("This campaign has already been applied; start a new campaign with `analyze`.")
    lines = {l["review_id"]: l for l in read_json(campaign / "review-lines.json")}
    meta = read_json(campaign / "campaign.json")
    decisions_dir = decisions_dir or campaign / "recert"
    files = sorted(decisions_dir.glob("*.csv"))
    if not files:
        raise WorkflowError(f"No decision files found in {decisions_dir}")

    problems: list[str] = []
    decided: dict[str, dict] = {}
    file_hashes = {}
    for path in files:
        file_hashes[path.name] = sha256_file(path)
        for n, row in enumerate(read_csv(path), start=2):
            where = f"{path.name} line {n}"
            rid = row.get("review_id", "")
            line = lines.get(rid)
            if line is None:
                problems.append(f"{where}: unknown review_id {rid!r}")
                continue
            if row.get("reviewer", "").lower() != line["reviewer"].lower():
                problems.append(f"{where}: {rid} belongs to {line['reviewer']}, not {row.get('reviewer')}")
                continue
            if row.get("identity") != line["identity"] or row.get("entitlement") != line["entitlement"]:
                problems.append(f"{where}: {rid} identity/entitlement was edited; only decision columns may change")
                continue
            decision = row.get("decision", "").strip().upper()
            if not decision:
                continue
            if decision not in VALID_DECISIONS:
                problems.append(f"{where}: decision must be KEEP or REVOKE, got {row['decision']!r}")
                continue
            comment = row.get("decision_comment", "").strip()
            if decision == "KEEP" and line["recommendation"] == "REVOKE" and not comment:
                problems.append(f"{where}: {rid} keeps access the tool recommends revoking; decision_comment (justification) is required")
                continue
            if rid in decided:
                problems.append(f"{where}: {rid} decided more than once")
                continue
            decided[rid] = {"decision": decision, "comment": comment, "file": path.name}
    if problems:
        raise WorkflowError("Decision files have problems; nothing was planned.", problems)

    pending = [rid for rid in lines if rid not in decided]
    if require_complete and pending:
        raise WorkflowError(f"{len(pending)} line(s) have no decision yet and --require-complete is set",
                            [f"{rid} ({lines[rid]['reviewer']}: {lines[rid]['identity']} / {lines[rid]['entitlement']})" for rid in pending[:25]])

    changes = []
    for rid, d in decided.items():
        if d["decision"] != "REVOKE":
            continue
        l = lines[rid]
        changes.append({
            "change_id": f"C-{len(changes) + 1:03d}",
            "review_id": rid,
            "reviewer": l["reviewer"],
            "subject": l["identity"],
            "subject_name": l["display_name"],
            "system": l["system"],
            "entitlement_type": l["entitlement_type"],
            "entitlement": l["entitlement"],
            "action": l["revoke_action"],
            "recommendation": l["recommendation"],
            "findings": l["findings"],
            "decision_comment": d["comment"],
            "target": {k: l[k] for k in ("account_name", "account_id", "resource_id", "assignment_id", "entitlement_name", "state")},
        })
    overrides = sum(1 for rid, d in decided.items() if d["decision"] != lines[rid]["recommendation"])
    plan = {
        "campaign_id": meta["campaign_id"],
        "as_of": meta["as_of"],
        "created_at": now_iso(),
        "created_by": _actor(),
        "review_lines_sha256": sha256_file(campaign / "review-lines.json"),
        "decision_files": file_hashes,
        "counts": {"lines": len(lines), "decided": len(decided), "pending": len(pending),
                   "keep": sum(1 for d in decided.values() if d["decision"] == "KEEP"),
                   "revoke": len(changes), "overrides_of_recommendation": overrides},
        "changes": changes,
    }
    digest = sha256_text(canonical_json(plan))
    write_json(campaign / PLAN_FILE, {"plan": plan, "sha256": digest})
    audit.append(campaign / "audit.jsonl", "plan", plan["created_by"], plan_sha256=digest, **plan["counts"])
    return {"plan": plan, "sha256": digest}


def load_plan(campaign: Path) -> tuple[dict, str]:
    path = campaign / PLAN_FILE
    if not path.exists():
        raise WorkflowError("No change plan; run `accessreview plan` first.")
    doc = read_json(path)
    digest = sha256_text(canonical_json(doc["plan"]))
    if digest != doc.get("sha256"):
        raise WorkflowError("change-plan.json was modified after it was generated (hash mismatch). Re-run `plan`.")
    if doc["plan"]["review_lines_sha256"] != sha256_file(campaign / "review-lines.json"):
        raise WorkflowError("review-lines.json changed after the plan was built. Re-run `plan`.")
    return doc["plan"], digest


# --------------------------------------------------------------------------- approve

def approve(campaign: Path, config_dir: Path, approver: str, confirm: str | None = None,
            reject: bool = False, comment: str = "", prompt=input) -> dict:
    plan, digest = load_plan(campaign)
    approver = approver.strip().lower()
    if not approver or "@" not in approver:
        raise WorkflowError("--approver must be the approver's sign-in name (user@domain)")

    cfg = load_config(config_dir)
    meta = read_json(campaign / "campaign.json")
    if cfg.file_hashes.get("settings.json") != meta["config_hashes"].get("settings.json"):
        raise WorkflowError("config/settings.json changed since the analysis ran; approvers cannot be changed mid-campaign.")
    allowed = [a.lower() for a in cfg.settings.get("approvers", [])]
    if allowed and approver not in allowed:
        raise WorkflowError(f"{approver} is not an authorised approver (settings.json 'approvers').")

    problems = []
    for c in plan["changes"]:
        if c["subject"].lower() == approver:
            problems.append(f"{c['change_id']}: approver is the subject of this change")
        if c["reviewer"].lower() == approver:
            problems.append(f"{c['change_id']}: approver made the review decision (four-eyes rule)")
    if problems:
        raise WorkflowError("Approver is not independent of this plan.", problems)
    if not plan["changes"] and not reject:
        raise WorkflowError("The plan contains no changes; there is nothing to approve.")

    expected = digest[:8]
    if confirm is None:
        confirm = prompt(f"Type the first 8 characters of the plan hash ({digest[:4]}...) to {'reject' if reject else 'approve'} "
                         f"{len(plan['changes'])} change(s): ").strip()
    if confirm.lower() != expected:
        raise WorkflowError("Confirmation did not match the plan hash; nothing was approved.")

    now = datetime.now(UTC).replace(microsecond=0)
    approval = {
        "plan_sha256": digest,
        "campaign_id": plan["campaign_id"],
        "decision": "rejected" if reject else "approved",
        "approver": approver,
        "comment": comment,
        "changes": len(plan["changes"]),
        "at": now.isoformat(),
        "expires_at": (now + timedelta(hours=int(cfg.settings.get("approval_valid_hours", 72)))).isoformat(),
        "recorded_by_os_user": _actor(),
    }
    write_json(campaign / APPROVAL_FILE, approval)
    audit.append(campaign / "audit.jsonl", approval["decision"], approver, plan_sha256=digest,
                 changes=len(plan["changes"]), comment=comment)
    return approval


# --------------------------------------------------------------------------- apply

def check_approval(campaign: Path) -> tuple[dict, str, dict]:
    plan, digest = load_plan(campaign)
    if (campaign / APPLIED_FILE).exists():
        raise WorkflowError("This plan has already been applied; it cannot be applied twice.")
    path = campaign / APPROVAL_FILE
    if not path.exists():
        raise WorkflowError("No approval recorded. A human approver must run `accessreview approve` first.")
    approval = read_json(path)
    if approval.get("plan_sha256") != digest:
        raise WorkflowError("The approval is for a different version of the plan. Re-approve the current plan.")
    if approval.get("decision") != "approved":
        raise WorkflowError(f"The plan was {approval.get('decision')} by {approval.get('approver')}; nothing will be applied.")
    expires = parse_dt(approval.get("expires_at"))
    if expires and expires < datetime.now(UTC):
        raise WorkflowError(f"The approval expired at {approval['expires_at']}. Re-approve the plan.")
    return plan, digest, approval


def apply(campaign: Path, connector) -> dict:
    plan, digest, approval = check_approval(campaign)
    results = connector.apply(plan, digest, approval)
    record = {
        "plan_sha256": digest,
        "approved_by": approval["approver"],
        "connector": connector.name,
        "applied_at": now_iso(),
        "applied_by": _actor(),
        "results": results,
    }
    write_json(campaign / APPLIED_FILE, record)
    audit.append(campaign / "audit.jsonl", "apply", record["applied_by"], plan_sha256=digest,
                 connector=connector.name, approved_by=approval["approver"],
                 results={s: sum(1 for r in results if r["status"] == s) for s in {r["status"] for r in results}})
    return record
