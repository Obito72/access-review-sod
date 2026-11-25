"""Normalised data model. Every source (Entra ID, AWS IAM) is mapped onto these types
before any rule runs, so rules never deal with export formats."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

# Entitlement types that represent the account or a credential rather than a grant of access.
ACCOUNT_TYPES = {"account", "loginProfile", "accessKey"}


@dataclass
class Account:
    system: str                      # "entra" | "aws"
    username: str                    # UPN or IAM user name
    object_id: str = ""              # Entra object id or IAM user ARN
    enabled: bool = True
    created: datetime | None = None
    last_activity: datetime | None = None
    mfa: bool | None = None          # None = unknown
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class Entitlement:
    eid: str
    identity_key: str
    system: str                      # "entra" | "aws"
    etype: str                       # group, directoryRole, appRole, policy, inlinePolicy, account, loginProfile, accessKey
    name: str
    resource_id: str = ""
    assignment_id: str = ""
    via: str = "direct"              # "direct" or "group:<name>"
    state: str = "active"            # active | permanent | eligible | disabled
    last_used: datetime | None = None
    grants: list[str] = field(default_factory=list)   # keys inherited through this assignment (e.g. group policies)
    details: dict[str, Any] = field(default_factory=dict)
    # Filled by the catalog
    capabilities: set[str] = field(default_factory=set)
    privileged: bool = False
    sensitive: bool = False
    birthright: bool = False
    tier: int | None = None
    description: str = ""

    @property
    def key(self) -> str:
        return f"{self.system}:{self.etype}:{self.name}"

    @property
    def is_account(self) -> bool:
        return self.etype in ACCOUNT_TYPES

    @property
    def revocable(self) -> bool:
        return self.via == "direct" and self.state != "disabled"

    @property
    def label(self) -> str:
        suffix = f" ({self.state})" if self.state in ("permanent", "eligible") else ""
        return f"{self.name}{suffix}"


@dataclass
class Identity:
    key: str                         # lower-case UPN, or "aws:<user>" for an IAM user with no Entra match
    display_name: str
    upn: str = ""
    employee_id: str = ""
    department: str = ""
    job_title: str = ""
    manager_upn: str = ""
    user_type: str = "Member"        # Member | Guest | Unmatched
    entra: Account | None = None
    aws: Account | None = None
    entitlements: list[Entitlement] = field(default_factory=list)

    @property
    def active(self) -> bool:
        """An identity is active if its authoritative (Entra) account is enabled.
        IAM users with no Entra match are treated as active: they can still sign in."""
        if self.entra is not None:
            return self.entra.enabled
        return True

    @property
    def systems(self) -> list[str]:
        return [s for s, a in (("entra", self.entra), ("aws", self.aws)) if a is not None]

    def access(self) -> list[Entitlement]:
        """Entitlements that grant access (not the account/credential rows)."""
        return [e for e in self.entitlements if not e.is_account]


@dataclass
class Finding:
    rule_id: str
    rule_name: str
    category: str
    severity: str
    effect: str                      # "revoke" | "flag"
    identity_key: str
    message: str
    entitlement_ids: list[str] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)
    remediation: str = ""
    status: str = "open"             # open | excepted
    exception_id: str = ""

    @property
    def finding_id(self) -> str:
        from .util import short_hash
        return f"{self.rule_id}-{short_hash(self.rule_id, self.identity_key, *sorted(self.entitlement_ids), length=8)}"


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
