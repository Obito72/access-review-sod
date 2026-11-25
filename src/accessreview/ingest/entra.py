"""Microsoft Entra ID export loader.

Expected files (produced by scripts/export/Export-EntraAccess.ps1):

entra_users.csv
    id, userPrincipalName, displayName, mail, employeeId, department, jobTitle,
    managerUpn, accountEnabled, userType, createdDateTime, lastSignInDateTime,
    lastNonInteractiveSignInDateTime, isMfaRegistered

entra_assignments.csv
    userPrincipalName, assignmentType (group|directoryRole|appRole), resourceId,
    resourceName, assignmentId, assignedVia (direct|group:<name>),
    assignmentState (active|permanent|eligible)
"""
from __future__ import annotations

from pathlib import Path

from ..model import Account, Entitlement, Identity
from ..util import parse_bool, parse_dt, read_csv, short_hash

USER_COLUMNS = {"id", "userPrincipalName", "displayName", "accountEnabled"}
ASSIGNMENT_COLUMNS = {"userPrincipalName", "assignmentType", "resourceName"}
VALID_TYPES = {"group", "directoryRole", "appRole"}


class ExportError(ValueError):
    pass


def _check_columns(rows: list[dict], required: set[str], name: str) -> None:
    if not rows:
        return
    missing = required - set(rows[0].keys())
    if missing:
        raise ExportError(f"{name}: missing column(s) {', '.join(sorted(missing))}")


def load_entra(users_path: Path, assignments_path: Path | None, warnings: list[str]) -> dict[str, Identity]:
    users = read_csv(users_path)
    _check_columns(users, USER_COLUMNS, users_path.name)

    identities: dict[str, Identity] = {}
    for n, row in enumerate(users, start=2):
        upn = row.get("userPrincipalName", "")
        if not upn:
            warnings.append(f"{users_path.name} line {n}: no userPrincipalName, row skipped")
            continue
        key = upn.lower()
        if key in identities:
            warnings.append(f"{users_path.name} line {n}: duplicate user {upn}, later row ignored")
            continue
        last = [d for d in (parse_dt(row.get("lastSignInDateTime")),
                            parse_dt(row.get("lastNonInteractiveSignInDateTime"))) if d]
        enabled = parse_bool(row.get("accountEnabled"), default=True)
        account = Account(
            system="entra",
            username=upn,
            object_id=row.get("id", ""),
            enabled=bool(enabled),
            created=parse_dt(row.get("createdDateTime")),
            last_activity=max(last) if last else None,
            mfa=parse_bool(row.get("isMfaRegistered")),
            details={"mail": row.get("mail", "")},
        )
        ident = Identity(
            key=key,
            display_name=row.get("displayName") or upn,
            upn=upn,
            employee_id=row.get("employeeId", ""),
            department=row.get("department", ""),
            job_title=row.get("jobTitle", ""),
            manager_upn=(row.get("managerUpn") or "").lower(),
            user_type=row.get("userType") or "Member",
            entra=account,
        )
        # The sign-in itself is reviewable: revoking it means disabling the account.
        ident.entitlements.append(Entitlement(
            eid=short_hash(key, "entra:account"),
            identity_key=key, system="entra", etype="account", name="Entra ID sign-in",
            resource_id=account.object_id,
            state="active" if account.enabled else "disabled",
            last_used=account.last_activity,
        ))
        identities[key] = ident

    if assignments_path and assignments_path.exists():
        rows = read_csv(assignments_path)
        _check_columns(rows, ASSIGNMENT_COLUMNS, assignments_path.name)
        inherited: list[tuple[Identity, dict]] = []
        for n, row in enumerate(rows, start=2):
            key = row.get("userPrincipalName", "").lower()
            ident = identities.get(key)
            if ident is None:
                warnings.append(f"{assignments_path.name} line {n}: assignment for unknown user {key}, skipped")
                continue
            etype = row.get("assignmentType", "")
            if etype not in VALID_TYPES:
                warnings.append(f"{assignments_path.name} line {n}: unknown assignmentType {etype!r}, skipped")
                continue
            via = row.get("assignedVia") or "direct"
            if via != "direct":
                inherited.append((ident, row))
                continue
            ident.entitlements.append(Entitlement(
                eid=short_hash(key, "entra", etype, row.get("resourceId", ""), row["resourceName"]),
                identity_key=key, system="entra", etype=etype, name=row["resourceName"],
                resource_id=row.get("resourceId", ""),
                assignment_id=row.get("assignmentId", ""),
                via="direct",
                state=(row.get("assignmentState") or "active").lower(),
                last_used=ident.entra.last_activity if ident.entra else None,
            ))
        # Access that arrives through a group (e.g. an app role assigned to a group) is
        # attached to that group's row: removing the group membership is the remediation.
        for ident, row in inherited:
            group = row["assignedVia"].split(":", 1)[-1]
            parent = next((e for e in ident.entitlements
                           if e.system == "entra" and e.etype == "group" and e.name.lower() == group.lower()), None)
            grant_key = f"entra:{row['assignmentType']}:{row['resourceName']}"
            if parent:
                parent.grants.append(grant_key)
            else:
                warnings.append(f"{ident.upn}: {grant_key} inherited from group {group} that the user is not a direct member of")
    return identities
