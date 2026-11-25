"""Load exports from each source and correlate them into one identity list."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from ..model import Identity
from ..util import sha256_file, short_hash
from .aws import load_aws
from .entra import ExportError, load_entra

FILES = {
    "entra_users": "entra_users.csv",
    "entra_assignments": "entra_assignments.csv",
    "aws_credential_report": "aws_credential_report.csv",
    "aws_authorization_details": "aws_authorization_details.json",
}


@dataclass
class Dataset:
    identities: dict[str, Identity]
    warnings: list[str] = field(default_factory=list)
    file_hashes: dict[str, str] = field(default_factory=dict)
    correlation: dict[str, str] = field(default_factory=dict)   # aws user -> how it was matched


def load_dataset(input_dir: Path, settings: dict) -> Dataset:
    warnings: list[str] = []
    paths = {k: input_dir / v for k, v in FILES.items()}
    if not paths["entra_users"].exists():
        raise ExportError(f"{paths['entra_users']} not found: the Entra user export is required")

    identities = load_entra(paths["entra_users"], paths["entra_assignments"], warnings)
    hashes = {p.name: sha256_file(p) for p in paths.values() if p.exists()}
    correlation: dict[str, str] = {}

    if paths["aws_credential_report"].exists():
        aws_users = load_aws(paths["aws_credential_report"], paths["aws_authorization_details"], warnings)
        correlation = _correlate(identities, aws_users, settings.get("aws_correlation", ["tag:email", "tag:employeeId", "username"]), warnings)
    else:
        warnings.append("No AWS credential report: AWS IAM not reviewed")
    return Dataset(identities=identities, warnings=warnings, file_hashes=hashes, correlation=correlation)


def _correlate(identities: dict[str, Identity], aws_users: dict, methods: list[str], warnings: list[str]) -> dict[str, str]:
    by_mail = {}
    by_emp = {}
    by_local = {}
    for ident in identities.values():
        by_mail[ident.upn.lower()] = ident
        mail = (ident.entra.details.get("mail") if ident.entra else "") or ""
        if mail:
            by_mail[mail.lower()] = ident
        if ident.employee_id:
            by_emp[ident.employee_id.lower()] = ident
        by_local.setdefault(ident.upn.split("@")[0].lower(), ident)

    result: dict[str, str] = {}
    for name, user in sorted(aws_users.items()):
        match, how = None, ""
        tags = {k.lower(): v for k, v in user.tags.items()}
        for m in methods:
            if m == "tag:email" and tags.get("email"):
                match, how = by_mail.get(tags["email"].lower()), "tag:email"
            elif m == "tag:employeeId" and tags.get("employeeid"):
                match, how = by_emp.get(tags["employeeid"].lower()), "tag:employeeId"
            elif m == "username":
                match, how = by_local.get(name.lower()), "username"
            if match:
                break
        if match and match.aws is not None:
            warnings.append(f"AWS user {name} matches {match.upn}, who already has IAM user {match.aws.username}; treated as unmatched")
            match = None
        if match:
            ident = match
            ident.aws = user.account
            result[name] = how
        else:
            key = f"aws:{name.lower()}"
            ident = Identity(key=key, display_name=name, upn="", user_type="Unmatched", aws=user.account,
                             department=user.tags.get("department", ""))
            identities[key] = ident
            result[name] = "unmatched"
        for e in user.entitlements:
            e.identity_key = ident.key
            e.eid = short_hash(ident.key, "aws", e.etype, e.resource_id, e.name, e.assignment_id)
            ident.entitlements.append(e)
    return result
