#!/usr/bin/env python3
"""Generate the fictional sample exports in data/sample/ (50 identities, as of 2026-12-01).

48 Entra ID identities (46 members, 2 B2B guests) and 20 AWS IAM users, 2 of which have no
Entra owner, so 50 identities in total. Most people have clean, role-based access; specific people
carry planted problems so that every one of the 15 rules fires at least once, plus near misses
that must NOT fire (e.g. 85 days idle against a 90-day limit). The expected results are asserted
in tests/test_rules.py.

Usage:  python scripts/generate_sample_data.py [--out data/sample]
"""
from __future__ import annotations

import argparse
import csv
import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

AS_OF = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
DOMAIN = "contoso.com"
ACCOUNT = "123456789012"
NS = uuid.UUID("6f1c1a52-0d43-4c8e-9a51-3d1b8a7f0c11")

ROLE_IDS = {  # Entra built-in role template ids
    "Global Administrator": "62e90394-69f5-4237-9190-012177145e10",
    "User Administrator": "fe930be7-5e62-47db-91af-98c3a49a38b1",
    "Helpdesk Administrator": "729827e3-9c14-49f7-bb1b-9608f156bbb8",
    "Security Administrator": "194ae4cb-b126-40b2-bd5b-6091b380977d",
    "Security Reader": "5d6b6bb7-de71-4623-b4af-96380a352509",
    "Application Administrator": "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3",
}
AWS_GROUPS = {
    "Developers": ["DeveloperAccess", "ReadOnlyAccess"],
    "Prod-Deployers": ["ProdDeploy"],
    "Platform-Admins": ["AdministratorAccess"],
    "Auditors": ["SecurityAudit", "ReadOnlyAccess"],
    "Analytics-ReadOnly": ["ReadOnlyAccess"],
}
AWS_MANAGED = {"AdministratorAccess", "IAMFullAccess", "PowerUserAccess", "AmazonS3FullAccess", "SecurityAudit", "ReadOnlyAccess"}


def ago(days: int | None, hour: int = 9) -> str:
    if days is None:
        return ""
    return (AS_OF - timedelta(days=days)).replace(hour=hour, minute=12).strftime("%Y-%m-%dT%H:%M:%SZ")


def aws_ts(days):
    return (AS_OF - timedelta(days=days)).replace(minute=4).isoformat() if days is not None else None


def uid(*parts) -> str:
    return str(uuid.uuid5(NS, "|".join(parts)))


def P(local, name, dept, title, mgr, *, created=900, last=3, enabled=True, mfa=True, guest=False,
      groups=(), roles=(), apps=(), aws=None, upn=None):
    return dict(local=local, name=name, dept=dept, title=title, mgr=mgr, created=created, last=last,
                enabled=enabled, mfa=mfa, guest=guest, groups=list(groups), roles=list(roles),
                apps=list(apps), aws=aws, upn=upn)


def A(groups=(), policies=(), inline=(), console=True, console_last=2, mfa=True, keys=(), tags="email", created=700):
    """keys: list of (rotated_days_ago, last_used_days_ago or None)"""
    return dict(groups=list(groups), policies=list(policies), inline=list(inline), console=console,
                console_last=console_last, mfa=mfa, keys=list(keys), tags=tags, created=created)


FIN, IT, ENG, SEC, SAL, HR, EXE = "Finance", "IT", "Engineering", "Security", "Sales", "HR", "Executive"
ALL = "SG-All-Staff"
VM, PA, GL = "SAP ERP/AP.Vendor.Maintain", "SAP ERP/AP.Payment.Approve", "SAP ERP/GL.Reporting"
SFU, SFM = "Salesforce/Sales User", "Salesforce/Sales Manager"
WDA, WDU = "Workday/HR.Admin", "Workday/HR.User"

PEOPLE = [
    # Executive ---------------------------------------------------------------------------
    P("olivia.hart", "Olivia Hart", EXE, "Chief Executive Officer", "", groups=[ALL, "SG-Executive"]),  # LIFE-003 (no manager)

    # Finance (9) ---------------------------------------------------------------------------
    P("daniel.reyes", "Daniel Reyes", FIN, "Finance Director", "olivia.hart", groups=[ALL, "SG-Finance", "SG-Finance-Payroll"], apps=[GL]),
    P("priya.nair", "Priya Nair", FIN, "Finance Manager", "daniel.reyes", groups=[ALL, "SG-Finance", "SG-Finance-AP"], apps=[VM, PA]),  # SOD-001, valid exception
    P("tom.becker", "Tom Becker", FIN, "AP Clerk", "priya.nair", groups=[ALL, "SG-Finance", "SG-Finance-AP"], apps=[VM]),
    P("lena.vogel", "Lena Vogel", FIN, "AP Clerk", "priya.nair", groups=[ALL, "SG-Finance", "SG-Finance-AP"], apps=[VM, PA]),  # SOD-001, exception expired
    P("marcus.webb", "Marcus Webb", FIN, "AP Clerk", "priya.nair", groups=[ALL, "SG-Finance", "SG-Finance-AP"], apps=[VM]),
    P("ahmed.khan", "Ahmed Khan", FIN, "AP Supervisor", "daniel.reyes", groups=[ALL, "SG-Finance", "SG-Finance-AP"], apps=[PA]),
    P("grace.liu", "Grace Liu", FIN, "AP Supervisor", "daniel.reyes", groups=[ALL, "SG-Finance", "SG-Finance-AP", "SG-Finance-Payroll"], apps=[PA]),
    P("noah.fischer", "Noah Fischer", FIN, "Financial Analyst", "daniel.reyes", last=85, groups=[ALL, "SG-Finance"], apps=[GL]),  # near miss: 85 < 90
    P("emma.rossi", "Emma Rossi", FIN, "Financial Analyst", "daniel.reyes", last=120, groups=[ALL, "SG-Finance"], apps=[GL]),  # DORM-001

    # IT (7) ----------------------------------------------------------------------------------
    P("raj.patel", "Raj Patel", IT, "IT Director", "olivia.hart", groups=[ALL, "SG-IT"], roles=[("Global Administrator", "permanent")]),  # PRIV-002
    P("chloe.martin", "Chloe Martin", IT, "Systems Administrator", "raj.patel", groups=[ALL, "SG-IT"], roles=[("Global Administrator", "eligible")]),  # near miss: PIM eligible
    P("ben.okafor", "Ben Okafor", IT, "Systems Administrator", "raj.patel", groups=[ALL, "SG-IT"], roles=[("User Administrator", "permanent")]),
    P("mia.jensen", "Mia Jensen", IT, "Helpdesk Analyst", "ben.okafor", mfa=False, groups=[ALL, "SG-IT"], roles=[("Helpdesk Administrator", "permanent")]),  # PRIV-004 (Entra)
    P("lucas.silva", "Lucas Silva", IT, "Helpdesk Analyst", "ben.okafor", groups=[ALL, "SG-IT"], roles=[("Helpdesk Administrator", "permanent")]),
    P("ava.thompson", "Ava Thompson", IT, "Cloud Engineer", "raj.patel", groups=[ALL, "SG-IT"], aws=A(groups=["Platform-Admins"])),
    P("ethan.brooks", "Ethan Brooks", IT, "Cloud Engineer", "raj.patel", groups=[ALL, "SG-IT"], aws=A(groups=["Platform-Admins"], mfa=False)),  # PRIV-004 (AWS)

    # Engineering (11) ------------------------------------------------------------------------
    P("james.wilson", "James Wilson", ENG, "Engineering Manager", "olivia.hart", groups=[ALL, "SG-Engineering", "SG-CAB-Approvers"], aws=A(groups=["Developers"])),
    P("hannah.kim", "Hannah Kim", ENG, "Lead Engineer", "james.wilson", groups=[ALL, "SG-Engineering", "SG-CAB-Approvers"],
      aws=A(groups=["Developers", "Prod-Deployers"], tags="employeeId", keys=[(40, 1)])),  # SOD-002; matched by employeeId tag
    P("oliver.grant", "Oliver Grant", ENG, "Lead Engineer", "james.wilson", groups=[ALL, "SG-Engineering"], aws=A(groups=["Developers", "Prod-Deployers"], keys=[(30, 1)])),
    P("isla.morgan", "Isla Morgan", ENG, "Senior Engineer", "hannah.kim", groups=[ALL, "SG-Engineering"], aws=A(groups=["Developers", "Prod-Deployers"])),
    P("leo.zhang", "Leo Zhang", ENG, "Software Engineer", "hannah.kim", groups=[ALL, "SG-Engineering"], aws=A(groups=["Developers"], keys=[(80, 60)])),  # near miss: key 60 days
    P("zoe.adams", "Zoe Adams", ENG, "Software Engineer", "hannah.kim", groups=[ALL, "SG-Engineering"], aws=A(groups=["Developers"])),
    P("ryan.cole", "Ryan Cole", ENG, "Software Engineer", "oliver.grant", groups=[ALL, "SG-Engineering"], aws=A(groups=["Developers"], tags="none")),  # matched by user name
    P("sam.taylor", "Sam Taylor", ENG, "Software Engineer", "oliver.grant", groups=[ALL, "SG-Engineering"],
      aws=A(groups=["Developers"], keys=[(300, 200)])),  # DORM-003 (key idle 200 days)
    P("kai.mendes", "Kai Mendes", ENG, "Software Engineer", "oliver.grant", groups=[ALL, "SG-Engineering", "SG-HR-Confidential"], aws=A(groups=["Developers"])),  # PRIV-005
    P("ella.wright", "Ella Wright", ENG, "Software Engineer", "hannah.kim", groups=[ALL, "SG-Engineering"], aws=A(groups=["Developers"], console_last=150)),  # DORM-002
    P("max.huber", "Max Huber", ENG, "Software Engineer", "oliver.grant", groups=[ALL, "SG-Engineering"],
      aws=A(groups=["Developers"], keys=[(120, None)])),  # DORM-003 (key never used)

    # Security (4) ----------------------------------------------------------------------------
    P("fatima.ali", "Fatima Ali", SEC, "Security Manager", "olivia.hart", groups=[ALL, "SG-Security"], roles=[("Security Administrator", "permanent")]),
    P("jack.murphy", "Jack Murphy", SEC, "Security Analyst", "fatima.ali", groups=[ALL, "SG-Security"], roles=[("Security Reader", "permanent")], aws=A(groups=["Auditors"])),
    P("ruby.evans", "Ruby Evans", SEC, "Security Analyst", "fatima.ali", groups=[ALL, "SG-Security"], roles=[("Security Reader", "permanent")],
      aws=A(groups=["Auditors"], policies=["IAMFullAccess"])),  # SOD-003, PRIV-003
    P("omar.haddad", "Omar Haddad", SEC, "Security Engineer", "fatima.ali", groups=[ALL, "SG-Security"], roles=[("Security Administrator", "permanent")], aws=A(groups=["Auditors"])),

    # Sales (8) -------------------------------------------------------------------------------
    P("laura.bennett", "Laura Bennett", SAL, "Sales Director", "olivia.hart", groups=[ALL, "SG-Sales"], apps=[SFM]),
    P("david.cho", "David Cho", SAL, "Account Executive", "laura.bennett", groups=[ALL, "SG-Sales"], apps=[SFU],
      aws=A(policies=["AdministratorAccess"], console=False, keys=[(25, 3)])),  # PRIV-001, PRIV-003
    P("maya.singh", "Maya Singh", SAL, "Account Executive", "laura.bennett", groups=[ALL, "SG-Sales", "SG-Finance-AP"], apps=[SFU]),  # PRIV-005
    P("peter.novak", "Peter Novak", SAL, "Account Executive", "laura.bennett", groups=[ALL, "SG-Sales"], apps=[SFU]),
    P("julia.santos", "Julia Santos", SAL, "Account Executive", "laura.bennett", created=200, last=None, groups=[ALL, "SG-Sales"], apps=[SFU]),  # DORM-001 (never)
    P("alex.romero", "Alex Romero", SAL, "Account Executive", "laura.bennett", groups=[ALL, "SG-Sales"], apps=[SFU]),
    P("kate.dunn", "Kate Dunn", SAL, "Sales Operations Manager", "laura.bennett", groups=[ALL, "SG-Sales"], apps=[SFU, SFM]),
    P("victor.lang", "Victor Lang", SAL, "Account Executive", "laura.bennett", enabled=False, last=35, groups=[ALL, "SG-Sales"], apps=[SFU]),  # LIFE-001

    # HR (6) ----------------------------------------------------------------------------------
    P("sarah.cohen", "Sarah Cohen", HR, "HR Director", "olivia.hart", groups=[ALL, "SG-HR", "SG-HR-Confidential"], apps=[WDA]),
    P("tina.brown", "Tina Brown", HR, "HR Business Partner", "sarah.cohen", groups=[ALL, "SG-HR", "SG-HR-Confidential"], apps=[WDA]),
    P("felix.wagner", "Felix Wagner", HR, "HR Operations Specialist", "sarah.cohen", groups=[ALL, "SG-HR"], apps=[WDU],
      roles=[("User Administrator", "permanent")]),  # PRIV-001
    P("amy.clark", "Amy Clark", HR, "HR Business Partner", "sarah.cohen", groups=[ALL, "SG-HR", "SG-HR-Confidential"], apps=[WDU]),
    P("paul.reed", "Paul Reed", HR, "HR Manager", "sarah.cohen", enabled=False, last=20, groups=[ALL, "SG-HR", "SG-HR-Confidential"], apps=[WDA],
      aws=A(groups=["Analytics-ReadOnly"], console=False, keys=[(200, 6)])),  # LIFE-001 incl. AWS key still in use
    P("george.hall", "George Hall", HR, "HR Operations Specialist", "paul.reed", groups=[ALL, "SG-HR"], apps=[WDU]),  # LIFE-003 (manager disabled)

    # B2B guests (2) --------------------------------------------------------------------------
    P("jordan.miller", "Jordan Miller (PartnerCo)", "", "Contractor", "raj.patel", guest=True,
      upn="jordan.miller_partnerco.com#EXT#@contoso.onmicrosoft.com", roles=[("Application Administrator", "permanent")]),  # PRIV-006
    P("sakura.ito", "Sakura Ito (AuditFirm)", "", "External Auditor", "daniel.reyes", guest=True, last=12,
      upn="sakura.ito_auditfirm.com#EXT#@contoso.onmicrosoft.com", groups=["SG-Finance-Payroll"]),  # PRIV-006
]

ORPHANS = [  # IAM users with no Entra owner -> LIFE-002
    dict(name="svc-legacy-backup", aws=A(policies=["AmazonS3FullAccess"], console=False, keys=[(700, 2)], tags="none", created=1400)),
    dict(name="contractor-tmp", aws=A(policies=["PowerUserAccess"], console_last=40, mfa=False, tags="vendor", created=260)),
]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(Path(__file__).resolve().parent.parent / "data" / "sample"))
    out = Path(ap.parse_args().out)
    out.mkdir(parents=True, exist_ok=True)

    users, assigns, report, aws_users = [], [], [], []
    for n, p in enumerate(PEOPLE, start=1):
        upn = p["upn"] or f"{p['local']}@{DOMAIN}"
        oid = uid("user", upn)
        users.append({
            "id": oid, "userPrincipalName": upn, "displayName": p["name"],
            "mail": f"{p['local']}@{DOMAIN}" if not p["guest"] else p["local"] + "@" + upn.split("_")[1].split("#")[0],
            "employeeId": "" if p["guest"] else f"E{1000 + n}",
            "department": p["dept"], "jobTitle": p["title"],
            "managerUpn": f"{p['mgr']}@{DOMAIN}" if p["mgr"] else "",
            "accountEnabled": "true" if p["enabled"] else "false",
            "userType": "Guest" if p["guest"] else "Member",
            "createdDateTime": ago(p["created"]),
            "lastSignInDateTime": ago(p["last"]),
            "lastNonInteractiveSignInDateTime": ago(p["last"] + 1 if p["last"] is not None else None, 3),
            "isMfaRegistered": "true" if p["mfa"] else "false",
        })
        for g in p["groups"]:
            assigns.append({"userPrincipalName": upn, "assignmentType": "group", "resourceId": uid("group", g), "resourceName": g,
                            "assignmentId": "", "assignedVia": "direct", "assignmentState": "active"})
        for r, state in p["roles"]:
            assigns.append({"userPrincipalName": upn, "assignmentType": "directoryRole", "resourceId": ROLE_IDS[r], "resourceName": r,
                            "assignmentId": uid("role", upn, r), "assignedVia": "direct", "assignmentState": state})
        for a in p["apps"]:
            assigns.append({"userPrincipalName": upn, "assignmentType": "appRole", "resourceId": uid("approle", a), "resourceName": a,
                            "assignmentId": uid("appassign", upn, a), "assignedVia": "direct", "assignmentState": "active"})
        if p["aws"]:
            tags = {"email": [{"Key": "email", "Value": f"{p['local']}@{DOMAIN}"}, {"Key": "department", "Value": p["dept"]}],
                    "employeeId": [{"Key": "employeeId", "Value": f"E{1000 + n}"}],
                    "none": []}[p["aws"]["tags"]]
            _aws_user(p["local"], p["aws"], tags, report, aws_users)

    for o in ORPHANS:
        tags = [{"Key": "email", "Value": "a.kowalski@vendorx.example"}, {"Key": "owner", "Value": "unknown"}] if o["aws"]["tags"] == "vendor" else []
        _aws_user(o["name"], o["aws"], tags, report, aws_users)

    _write_csv(out / "entra_users.csv", users)
    _write_csv(out / "entra_assignments.csv", assigns)
    _write_csv(out / "aws_credential_report.csv", [_root()] + report)
    details = {
        "UserDetailList": aws_users,
        "GroupDetailList": [{
            "Path": "/", "GroupName": g, "GroupId": "AGPA" + uid("g", g).replace("-", "")[:17].upper(),
            "Arn": f"arn:aws:iam::{ACCOUNT}:group/{g}", "CreateDate": aws_ts(1500), "GroupPolicyList": [],
            "AttachedManagedPolicies": [{"PolicyName": pn, "PolicyArn": _policy_arn(pn)} for pn in pols]}
            for g, pols in AWS_GROUPS.items()],
        "RoleDetailList": [], "Policies": [],
    }
    with open(out / "aws_authorization_details.json", "w", encoding="utf-8") as fh:
        json.dump(details, fh, indent=2)
        fh.write("\n")
    print(f"Wrote {len(users)} Entra users, {len(assigns)} assignments, {len(aws_users)} IAM users "
          f"({len(users) + len(ORPHANS)} identities) to {out}")


def _policy_arn(name: str) -> str:
    return f"arn:aws:iam::aws:policy/{name}" if name in AWS_MANAGED else f"arn:aws:iam::{ACCOUNT}:policy/{name}"


def _aws_user(name, a, tags, report, aws_users):
    keys = a["keys"] + [None] * (2 - len(a["keys"]))
    row = {
        "user": name, "arn": f"arn:aws:iam::{ACCOUNT}:user/{name}", "user_creation_time": aws_ts(a["created"]),
        "password_enabled": "true" if a["console"] else "false",
        "password_last_used": (aws_ts(a["console_last"]) if a["console_last"] is not None else "no_information") if a["console"] else "N/A",
        "password_last_changed": aws_ts(min(a["created"], 90)) if a["console"] else "N/A",
        "password_next_rotation": "N/A", "mfa_active": "true" if a["mfa"] else "false",
    }
    for i, k in enumerate(keys, start=1):
        row[f"access_key_{i}_active"] = "true" if k else "false"
        row[f"access_key_{i}_last_rotated"] = aws_ts(k[0]) if k else "N/A"
        row[f"access_key_{i}_last_used_date"] = (aws_ts(k[1]) if k[1] is not None else "N/A") if k else "N/A"
        row[f"access_key_{i}_last_used_region"] = ("eu-west-1" if k[1] is not None else "N/A") if k else "N/A"
        row[f"access_key_{i}_last_used_service"] = ("s3" if k[1] is not None else "N/A") if k else "N/A"
    row.update({"cert_1_active": "false", "cert_1_last_rotated": "N/A", "cert_2_active": "false", "cert_2_last_rotated": "N/A"})
    report.append(row)
    aws_users.append({
        "Path": "/", "UserName": name, "UserId": "AIDA" + uid("u", name).replace("-", "")[:17].upper(),
        "Arn": row["arn"], "CreateDate": row["user_creation_time"],
        "UserPolicyList": [{"PolicyName": pn, "PolicyDocument": {"Version": "2012-10-17", "Statement": []}} for pn in a["inline"]],
        "GroupList": a["groups"],
        "AttachedManagedPolicies": [{"PolicyName": pn, "PolicyArn": _policy_arn(pn)} for pn in a["policies"]],
        "Tags": tags,
    })


def _root():
    r = {"user": "<root_account>", "arn": f"arn:aws:iam::{ACCOUNT}:root", "user_creation_time": aws_ts(2000),
         "password_enabled": "not_supported", "password_last_used": aws_ts(400), "password_last_changed": "not_supported",
         "password_next_rotation": "not_supported", "mfa_active": "true"}
    for i in (1, 2):
        r.update({f"access_key_{i}_active": "false", f"access_key_{i}_last_rotated": "N/A", f"access_key_{i}_last_used_date": "N/A",
                  f"access_key_{i}_last_used_region": "N/A", f"access_key_{i}_last_used_service": "N/A"})
    r.update({"cert_1_active": "false", "cert_1_last_rotated": "N/A", "cert_2_active": "false", "cert_2_last_rotated": "N/A"})
    return r


def _write_csv(path: Path, rows: list[dict]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    main()
