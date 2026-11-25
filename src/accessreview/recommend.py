"""Turn findings into a recertification line per (identity, entitlement), routed to a reviewer,
with a KEEP or REVOKE recommendation and the reason for it."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict, dataclass

from .model import SEVERITY_ORDER, Finding, Identity
from .rules import Context
from .util import fmt_dt, short_hash

ACTION_LABEL = {
    ("entra", "account"): "Disable account and revoke sessions",
    ("entra", "group"): "Remove group membership",
    ("entra", "directoryRole"): "Remove directory role assignment",
    ("entra", "appRole"): "Remove app role assignment",
    ("aws", "group"): "Remove from IAM group",
    ("aws", "policy"): "Detach managed policy",
    ("aws", "inlinePolicy"): "Delete inline policy",
    ("aws", "loginProfile"): "Delete console password",
    ("aws", "accessKey"): "Deactivate access key",
}

REVIEW_COLUMNS = [
    "review_id", "reviewer", "identity", "display_name", "department", "job_title", "user_type",
    "system", "entitlement_type", "entitlement", "privileged", "last_activity",
    "recommendation", "risk", "reason", "findings", "revoke_action",
    "decision", "decision_comment",
]


@dataclass
class ReviewLine:
    review_id: str
    reviewer: str
    identity: str
    display_name: str
    department: str
    job_title: str
    user_type: str
    system: str
    entitlement_type: str
    entitlement: str
    privileged: str
    last_activity: str
    recommendation: str
    risk: str
    reason: str
    findings: str
    revoke_action: str
    decision: str = ""
    decision_comment: str = ""
    # Not written to the reviewer CSV, but kept in review-lines.json so the plan step can act on it
    eid: str = ""
    resource_id: str = ""
    assignment_id: str = ""
    account_name: str = ""
    account_id: str = ""
    entitlement_name: str = ""
    state: str = ""

    def as_dict(self) -> dict:
        return asdict(self)


def route_reviewer(ident: Identity, ctx: Context) -> str:
    fallback = ctx.settings["fallback_reviewer"]
    if not ident.manager_upn or ident.manager_upn == ident.key:
        return fallback
    mgr = ctx.identities.get(ident.manager_upn)
    if mgr is None or not mgr.active:
        return fallback
    return mgr.upn


def build_review(ctx: Context, findings: list[Finding]) -> list[ReviewLine]:
    by_ent: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        for eid in f.entitlement_ids:
            by_ent[eid].append(f)
    account_level: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        if not f.entitlement_ids:
            account_level[f.identity_key].append(f)

    lines: list[ReviewLine] = []
    for ident in sorted(ctx.identities.values(), key=lambda i: (route_reviewer(i, ctx), i.key)):
        reviewer = route_reviewer(ident, ctx)
        for e in ident.entitlements:
            if not e.revocable:
                continue
            fs = sorted(by_ent.get(e.eid, []), key=lambda f: SEVERITY_ORDER[f.severity])
            open_revoke = [f for f in fs if f.status == "open" and f.effect == "revoke"]
            flags = [f for f in fs if f.status == "open" and f.effect == "flag"]
            excepted = [f for f in fs if f.status == "excepted"]

            if open_revoke:
                rec = "REVOKE"
                reason = "; ".join(f"{f.rule_id}: {f.message}" for f in open_revoke)
            else:
                rec = "KEEP"
                parts = []
                if excepted:
                    parts += [f"{f.rule_id} accepted under exception {f.exception_id} "
                              f"(approved by {f.evidence['exception']['approved_by']}, expires {f.evidence['exception']['expires']})"
                              for f in excepted]
                if flags:
                    parts += [f"{f.rule_id}: {f.message} - remediate: {f.remediation}" if f.remediation
                              else f"{f.rule_id}: {f.message}" for f in flags]
                if not parts:
                    parts.append(_keep_reason(ident, e, ctx))
                reason = "; ".join(parts)

            worst = min((SEVERITY_ORDER[f.severity] for f in fs if f.status == "open"), default=None)
            risk = next((k for k, v in SEVERITY_ORDER.items() if v == worst), "none") if worst is not None else "none"
            acct = ident.entra if e.system == "entra" else ident.aws
            lines.append(ReviewLine(
                review_id=f"R-{short_hash(ident.key, e.eid, length=8)}",
                reviewer=reviewer,
                identity=ident.upn or (ident.aws.username if ident.aws else ident.key),
                display_name=ident.display_name,
                department=ident.department,
                job_title=ident.job_title,
                user_type=ident.user_type,
                system=e.system,
                entitlement_type=e.etype,
                entitlement=e.label,
                privileged="yes" if e.privileged else "",
                last_activity=fmt_dt(e.last_used) or "never",
                recommendation=rec,
                risk=risk,
                reason=reason,
                findings=" ".join(sorted({f.rule_id for f in fs})),
                revoke_action=ACTION_LABEL.get((e.system, e.etype), "Remove"),
                eid=e.eid,
                resource_id=e.resource_id,
                assignment_id=e.assignment_id,
                account_name=acct.username if acct else "",
                account_id=acct.object_id if acct else "",
                entitlement_name=e.name,
                state=e.state,
            ))
    return lines


def _keep_reason(ident: Identity, e, ctx: Context) -> str:
    if e.is_account:
        return "Account in use, no findings"
    if e.birthright:
        return "Birthright access for all staff"
    if e.privileged:
        return f"Privileged; held within an approved department ({ident.department}). Confirm it is still needed"
    share = ctx.peer_share(ident, e)
    if share and share[1]:
        return f"Consistent with peer group: {share[0]} of {share[1]} in {ident.department} hold it"
    return "No findings"
