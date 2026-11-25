"""Rule engine. Each rule in config/rules.json names a `type`; the type is implemented here
and reads its thresholds from `params`, so policy lives in the rule file, not in code."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Iterable

from .model import Entitlement, Finding, Identity
from .util import days_between, fmt_dt


@dataclass
class Context:
    identities: dict[str, Identity]
    as_of: datetime
    settings: dict
    _peer_index: dict | None = field(default=None, repr=False)

    def active_members(self) -> Iterable[Identity]:
        return (i for i in self.identities.values() if i.active and i.user_type == "Member")

    def peer_index(self):
        """department -> (active member count, {entitlement key: holders})"""
        if self._peer_index is None:
            idx: dict[str, list] = defaultdict(lambda: [0, defaultdict(set)])
            for ident in self.active_members():
                dept = ident.department.strip().lower()
                if not dept:
                    continue
                idx[dept][0] += 1
                for e in ident.access():
                    idx[dept][1][e.key].add(ident.key)
            self._peer_index = idx
        return self._peer_index

    def peer_share(self, ident: Identity, ent: Entitlement) -> tuple[int, int] | None:
        dept = ident.department.strip().lower()
        entry = self.peer_index().get(dept)
        if not entry:
            return None
        size, holders = entry
        return len(holders.get(ent.key, ())), size


RuleFn = Callable[[dict, Context], list[Finding]]
RULE_TYPES: dict[str, RuleFn] = {}


def rule_type(name: str):
    def deco(fn: RuleFn) -> RuleFn:
        RULE_TYPES[name] = fn
        return fn
    return deco


def _finding(rule: dict, ident: Identity, message: str, ents: list[Entitlement] | None = None, **evidence) -> Finding:
    return Finding(
        rule_id=rule["id"], rule_name=rule["name"], category=rule["category"], severity=rule["severity"],
        effect=rule["effect"], identity_key=ident.key, message=message,
        entitlement_ids=[e.eid for e in (ents or [])], evidence=evidence,
        remediation=rule.get("remediation", ""))


def _account_row(ident: Identity, system: str = "entra") -> list[Entitlement]:
    return [e for e in ident.entitlements if e.system == system and e.etype == "account"]


# --------------------------------------------------------------------------- dormant accounts

@rule_type("entra_inactive")
def entra_inactive(rule: dict, ctx: Context) -> list[Finding]:
    days = int(rule.get("params", {}).get("days", 90))
    out = []
    for ident in ctx.identities.values():
        acct = ident.entra
        if not acct or not acct.enabled:
            continue
        if acct.last_activity:
            idle = days_between(acct.last_activity, ctx.as_of)
            if idle > days:
                out.append(_finding(rule, ident, f"No Entra sign-in for {idle} days (last {fmt_dt(acct.last_activity)}; limit {days})",
                                    _account_row(ident), idle_days=idle, last_sign_in=fmt_dt(acct.last_activity)))
        elif acct.created and days_between(acct.created, ctx.as_of) > days:
            age = days_between(acct.created, ctx.as_of)
            out.append(_finding(rule, ident, f"Never signed in; account created {age} days ago ({fmt_dt(acct.created)})",
                                _account_row(ident), idle_days=age, last_sign_in="never"))
    return out


@rule_type("aws_console_inactive")
def aws_console_inactive(rule: dict, ctx: Context) -> list[Finding]:
    days = int(rule.get("params", {}).get("days", 90))
    out = []
    for ident in ctx.identities.values():
        for e in ident.entitlements:
            if e.system != "aws" or e.etype != "loginProfile":
                continue
            ref = e.last_used or (ident.aws.created if ident.aws else None)
            if ref and days_between(ref, ctx.as_of) > days:
                idle = days_between(ref, ctx.as_of)
                when = f"last used {fmt_dt(e.last_used)}" if e.last_used else f"never used, user created {fmt_dt(ref)}"
                out.append(_finding(rule, ident, f"AWS console password idle {idle} days ({when})", [e], idle_days=idle))
    return out


@rule_type("aws_key_inactive")
def aws_key_inactive(rule: dict, ctx: Context) -> list[Finding]:
    days = int(rule.get("params", {}).get("days", 90))
    out = []
    for ident in ctx.identities.values():
        for e in ident.entitlements:
            if e.system != "aws" or e.etype != "accessKey":
                continue
            ref = e.last_used or e.details.get("last_rotated")
            if ref and days_between(ref, ctx.as_of) > days:
                idle = days_between(ref, ctx.as_of)
                when = f"last used {fmt_dt(e.last_used)}" if e.last_used else f"never used, created {fmt_dt(ref)}"
                out.append(_finding(rule, ident, f"{e.name} active but idle {idle} days ({when})", [e], idle_days=idle))
    return out


# --------------------------------------------------------------------------- excess privilege

@rule_type("privileged_outside_departments")
def privileged_outside_departments(rule: dict, ctx: Context) -> list[Finding]:
    allowed = {d.lower() for d in rule.get("params", {}).get("allowed_departments", [])}
    out = []
    for ident in ctx.active_members():
        if ident.department.lower() in allowed:
            continue
        ents = [e for e in ident.access() if e.privileged and e.revocable]
        if ents:
            names = ", ".join(e.label for e in ents)
            out.append(_finding(rule, ident, f"{ident.department or 'No department'} user holds privileged access: {names}",
                                ents, department=ident.department))
    return out


@rule_type("standing_privileged_role")
def standing_privileged_role(rule: dict, ctx: Context) -> list[Finding]:
    max_tier = int(rule.get("params", {}).get("max_tier", 0))
    out = []
    for ident in ctx.identities.values():
        if not ident.active:
            continue
        for e in ident.access():
            if (e.system == "entra" and e.etype == "directoryRole" and e.privileged
                    and e.tier is not None and e.tier <= max_tier and e.state in ("permanent", "active")):
                out.append(_finding(rule, ident, f"Standing (non-PIM) tier-{e.tier} role: {e.name}", [e], tier=e.tier))
    return out


@rule_type("aws_direct_privileged_policy")
def aws_direct_privileged_policy(rule: dict, ctx: Context) -> list[Finding]:
    out = []
    for ident in ctx.identities.values():
        ents = [e for e in ident.access() if e.system == "aws" and e.etype in ("policy", "inlinePolicy")
                and e.privileged and e.via == "direct"]
        for e in ents:
            out.append(_finding(rule, ident, f"Privileged policy {e.name} attached directly to IAM user {ident.aws.username if ident.aws else ''}", [e]))
    return out


@rule_type("privileged_without_mfa")
def privileged_without_mfa(rule: dict, ctx: Context) -> list[Finding]:
    out = []
    for ident in ctx.identities.values():
        if not ident.active:
            continue
        if ident.entra and ident.entra.mfa is False:
            ents = [e for e in ident.access() if e.system == "entra" and e.privileged]
            if ents:
                out.append(_finding(rule, ident, "Privileged Entra access but no MFA method registered", ents, system="entra"))
        if ident.aws and ident.aws.mfa is False and ident.aws.details.get("password_enabled"):
            ents = [e for e in ident.access() if e.system == "aws" and e.privileged]
            if ents:
                out.append(_finding(rule, ident, "Privileged AWS access with console password but no MFA device", ents, system="aws"))
    return out


@rule_type("peer_outlier")
def peer_outlier(rule: dict, ctx: Context) -> list[Finding]:
    p = rule.get("params", {})
    max_share = float(p.get("max_peer_share", 0.15))
    min_size = int(p.get("min_peer_group_size", 5))
    include_priv = bool(p.get("include_privileged", False))
    out = []
    for ident in ctx.active_members():
        for e in ident.access():
            if e.birthright or not e.revocable or (e.privileged and not include_priv):
                continue
            share = ctx.peer_share(ident, e)
            if not share:
                continue
            holders, size = share
            if size >= min_size and holders / size < max_share:
                out.append(_finding(rule, ident,
                                    f"{e.name}: held by {holders} of {size} people in {ident.department} "
                                    f"({holders / size:.0%}, threshold {max_share:.0%})",
                                    [e], holders=holders, peer_group_size=size))
    return out


@rule_type("guest_privileged")
def guest_privileged(rule: dict, ctx: Context) -> list[Finding]:
    out = []
    for ident in ctx.identities.values():
        if ident.user_type != "Guest" or not ident.active:
            continue
        ents = [e for e in ident.access() if e.privileged or e.sensitive]
        if ents:
            out.append(_finding(rule, ident, "Guest account holds privileged or sensitive access: " + ", ".join(e.label for e in ents), ents))
    return out


# --------------------------------------------------------------------------- lifecycle

@rule_type("disabled_with_access")
def disabled_with_access(rule: dict, ctx: Context) -> list[Finding]:
    out = []
    for ident in ctx.identities.values():
        if not ident.entra or ident.entra.enabled:
            continue
        ents = [e for e in ident.entitlements if e.revocable and not (e.system == "entra" and e.etype == "account")]
        if ents:
            aws_live = [e for e in ents if e.system == "aws" and e.is_account]
            msg = f"Entra account disabled but {len(ents)} entitlement(s) remain"
            if aws_live:
                msg += f"; AWS credentials still active ({', '.join(e.name for e in aws_live)})"
            out.append(_finding(rule, ident, msg, ents, remaining=len(ents)))
    return out


@rule_type("orphan_account")
def orphan_account(rule: dict, ctx: Context) -> list[Finding]:
    out = []
    for ident in ctx.identities.values():
        if ident.entra is None and ident.aws is not None:
            ents = [e for e in ident.entitlements if e.revocable]
            if not ents:
                continue   # no credentials or access left: nothing to review (deleting the user is an admin task)
            out.append(_finding(rule, ident, f"IAM user {ident.aws.username} has no matching Entra identity (no owner)",
                                ents, aws_user=ident.aws.username))
    return out


@rule_type("missing_manager")
def missing_manager(rule: dict, ctx: Context) -> list[Finding]:
    out = []
    for ident in ctx.active_members():
        if not ident.entra:
            continue
        mgr = ctx.identities.get(ident.manager_upn) if ident.manager_upn else None
        if not ident.manager_upn:
            reason = "no manager set"
        elif mgr is None:
            reason = f"manager {ident.manager_upn} not found in directory"
        elif not mgr.active:
            reason = f"manager {ident.manager_upn} is disabled"
        elif mgr.key == ident.key:
            reason = "user is their own manager"
        else:
            continue
        out.append(_finding(rule, ident, f"Cannot route review to a manager: {reason}", _account_row(ident), reason=reason))
    return out


# --------------------------------------------------------------------------- segregation of duties

@rule_type("sod")
def sod(rule: dict, ctx: Context) -> list[Finding]:
    p = rule["params"]
    left, right = set(p["left"]), set(p["right"])
    side = p.get("revoke_side", "right")
    out = []
    for ident in ctx.identities.values():
        if not ident.active:
            continue
        lents = [e for e in ident.access() if e.capabilities & left]
        rents = [e for e in ident.access() if e.capabilities & right]
        if not lents or not rents:
            continue
        chosen = side
        if side == "auto":
            chosen = _less_common_side(ctx, ident, lents, rents)
        target = lents if chosen == "left" else rents
        target = [e for e in target if e.revocable] or target
        msg = (f"Holds both {'/'.join(sorted(left))} ({', '.join(e.name for e in lents)}) and "
               f"{'/'.join(sorted(right))} ({', '.join(e.name for e in rents)})")
        out.append(_finding(rule, ident, msg, target,
                            left=[e.key for e in lents], right=[e.key for e in rents], revoke_side=chosen))
    return out


def _less_common_side(ctx: Context, ident: Identity, lents: list[Entitlement], rents: list[Entitlement]) -> str:
    """Pick the side whose access is less typical for the person's department (lower peer share).
    Ties go to the right side, which by convention is the approval/control duty."""
    def share(ents):
        vals = []
        for e in ents:
            s = ctx.peer_share(ident, e)
            vals.append(s[0] / s[1] if s and s[1] else 0.0)
        return max(vals) if vals else 0.0
    return "left" if share(lents) < share(rents) else "right"


# --------------------------------------------------------------------------- run

def run_rules(rules: list[dict], ctx: Context, exceptions: list, warnings: list[str]) -> list[Finding]:
    import fnmatch

    findings: list[Finding] = []
    for rule in rules:
        if rule.get("enabled", True) is False:
            continue
        findings.extend(RULE_TYPES[rule["type"]](rule, ctx))

    ents_by_id = {e.eid: e for i in ctx.identities.values() for e in i.entitlements}
    for x in exceptions:
        if x.expires and x.expires < ctx.as_of:
            warnings.append(f"Exception {x.id} ({x.rule} for {x.identity}) expired {fmt_dt(x.expires)}: finding stays open")
    for f in findings:
        for x in exceptions:
            if x.rule != f.rule_id or x.identity != f.identity_key or (x.expires and x.expires < ctx.as_of):
                continue
            keys = [ents_by_id[i].key for i in f.entitlement_ids if i in ents_by_id]
            if x.entitlement in ("", "*") or any(fnmatch.fnmatchcase(k.lower(), x.entitlement.lower()) for k in keys):
                f.status, f.exception_id = "excepted", x.id
                f.evidence["exception"] = {"id": x.id, "approved_by": x.approved_by, "reason": x.reason,
                                           "expires": fmt_dt(x.expires)}
                break
    return findings
