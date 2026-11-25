"""AWS IAM export loader.

Expected files (produced by scripts/export/export_aws_iam.sh, unmodified AWS formats):

aws_credential_report.csv
    output of `aws iam get-credential-report` (base64-decoded)
aws_authorization_details.json
    output of `aws iam get-account-authorization-details`
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from ..model import Account, Entitlement
from ..util import parse_bool, parse_dt, read_csv, read_json

REPORT_COLUMNS = {"user", "arn", "user_creation_time", "password_enabled", "mfa_active",
                  "access_key_1_active", "access_key_1_last_used_date"}


@dataclass
class AwsUser:
    account: Account
    tags: dict[str, str] = field(default_factory=dict)
    entitlements: list[Entitlement] = field(default_factory=list)   # identity_key and eid filled in by correlation


def load_aws(report_path: Path, details_path: Path | None, warnings: list[str]) -> dict[str, AwsUser]:
    rows = read_csv(report_path)
    if rows:
        missing = REPORT_COLUMNS - set(rows[0])
        if missing:
            raise ValueError(f"{report_path.name}: missing column(s) {', '.join(sorted(missing))}")

    users: dict[str, AwsUser] = {}
    for row in rows:
        name = row["user"]
        if name == "<root_account>":
            continue
        keys = []
        for i in (1, 2):
            if parse_bool(row.get(f"access_key_{i}_active"), False):
                keys.append({
                    "index": i,
                    "last_rotated": parse_dt(row.get(f"access_key_{i}_last_rotated")),
                    "last_used": parse_dt(row.get(f"access_key_{i}_last_used_date")),
                    "last_used_service": row.get(f"access_key_{i}_last_used_service", ""),
                })
        password_enabled = bool(parse_bool(row.get("password_enabled"), False))
        password_last_used = parse_dt(row.get("password_last_used"))
        activity = [d for d in [password_last_used, *[k["last_used"] for k in keys]] if d]
        acct = Account(
            system="aws", username=name, object_id=row.get("arn", ""),
            enabled=password_enabled or bool(keys),
            created=parse_dt(row.get("user_creation_time")),
            last_activity=max(activity) if activity else None,
            mfa=parse_bool(row.get("mfa_active")),
            details={"password_enabled": password_enabled, "password_last_used": password_last_used,
                     "access_keys": keys},
        )
        user = AwsUser(account=acct)
        if password_enabled:
            user.entitlements.append(Entitlement(
                eid="", identity_key="", system="aws", etype="loginProfile", name="AWS console password",
                resource_id=name, last_used=password_last_used))
        for k in keys:
            user.entitlements.append(Entitlement(
                eid="", identity_key="", system="aws", etype="accessKey", name=f"Access key {k['index']}",
                resource_id=name, assignment_id=str(k["index"]), last_used=k["last_used"],
                details={"last_rotated": k["last_rotated"], "index": k["index"]}))
        users[name] = user

    if not details_path or not details_path.exists():
        warnings.append("AWS authorization details not supplied: only credentials are reviewed")
        return users

    details = read_json(details_path)
    groups = {g["GroupName"]: g for g in details.get("GroupDetailList", [])}
    for u in details.get("UserDetailList", []):
        name = u["UserName"]
        user = users.get(name)
        if user is None:
            # In authorization details but not in the credential report (report older than the user).
            warnings.append(f"AWS user {name} missing from credential report; credential checks skipped")
            user = AwsUser(account=Account(system="aws", username=name, object_id=u.get("Arn", ""),
                                           created=parse_dt(u.get("CreateDate"))))
            users[name] = user
        user.tags = {t["Key"]: t["Value"] for t in u.get("Tags", [])}
        for gname in u.get("GroupList", []):
            g = groups.get(gname, {})
            grants = [f"aws:policy:{p['PolicyName']}" for p in g.get("AttachedManagedPolicies", [])]
            grants += [f"aws:inlinePolicy:{p['PolicyName']}" for p in g.get("GroupPolicyList", [])]
            user.entitlements.append(Entitlement(
                eid="", identity_key="", system="aws", etype="group", name=gname,
                resource_id=g.get("Arn", gname), grants=grants,
                last_used=user.account.last_activity))
        for p in u.get("AttachedManagedPolicies", []):
            user.entitlements.append(Entitlement(
                eid="", identity_key="", system="aws", etype="policy", name=p["PolicyName"],
                resource_id=p.get("PolicyArn", ""), last_used=user.account.last_activity))
        for p in u.get("UserPolicyList", []):
            user.entitlements.append(Entitlement(
                eid="", identity_key="", system="aws", etype="inlinePolicy", name=p["PolicyName"],
                resource_id=p["PolicyName"], last_used=user.account.last_activity))
    return users
