"""Load and validate the rule file, entitlement catalog, exceptions and settings."""
from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from .model import SEVERITY_ORDER, Entitlement
from .util import parse_dt, read_json, sha256_file

DEFAULT_SETTINGS = {
    "fallback_reviewer": "iam-governance@example.com",
    "approvers": [],
    "approval_valid_hours": 72,
    "aws_correlation": ["tag:email", "tag:employeeId", "username"],
}


class ConfigError(ValueError):
    pass


@dataclass
class CatalogEntry:
    match: str
    capabilities: set[str] = field(default_factory=set)
    privileged: bool = False
    sensitive: bool = False
    birthright: bool = False
    tier: int | None = None
    description: str = ""


@dataclass
class Exception_:
    id: str
    rule: str
    identity: str
    entitlement: str
    approved_by: str
    reason: str
    expires: datetime | None


@dataclass
class Config:
    rules: list[dict]
    catalog: list[CatalogEntry]
    exceptions: list[Exception_]
    settings: dict
    file_hashes: dict[str, str]

    def classify(self, ent: Entitlement) -> None:
        """Apply catalog metadata to an entitlement, including what it inherits (e.g. group policies)."""
        for key in [ent.key, *ent.grants]:
            for entry in self.catalog:
                if fnmatch.fnmatchcase(key.lower(), entry.match.lower()):
                    ent.capabilities |= entry.capabilities
                    ent.privileged = ent.privileged or entry.privileged
                    ent.sensitive = ent.sensitive or entry.sensitive
                    if key == ent.key:
                        ent.birthright = ent.birthright or entry.birthright
                        ent.description = ent.description or entry.description
                    if entry.tier is not None:
                        ent.tier = entry.tier if ent.tier is None else min(ent.tier, entry.tier)


def load_config(config_dir: Path) -> Config:
    paths = {
        "rules": config_dir / "rules.json",
        "catalog": config_dir / "entitlement-catalog.json",
        "exceptions": config_dir / "exceptions.json",
        "settings": config_dir / "settings.json",
    }
    if not paths["rules"].exists():
        raise ConfigError(f"rule file not found: {paths['rules']}")
    rules = read_json(paths["rules"]).get("rules", [])
    _validate_rules(rules)

    catalog = []
    if paths["catalog"].exists():
        for e in read_json(paths["catalog"]).get("entries", []):
            if "match" not in e:
                raise ConfigError(f"catalog entry without 'match': {e}")
            catalog.append(CatalogEntry(
                match=e["match"], capabilities=set(e.get("capabilities", [])),
                privileged=bool(e.get("privileged")), sensitive=bool(e.get("sensitive")),
                birthright=bool(e.get("birthright")), tier=e.get("tier"), description=e.get("description", "")))

    exceptions = []
    if paths["exceptions"].exists():
        for x in read_json(paths["exceptions"]).get("exceptions", []):
            for k in ("id", "rule", "identity", "approved_by", "reason", "expires"):
                if not x.get(k):
                    raise ConfigError(f"exception {x.get('id', '?')}: '{k}' is required (exceptions must be approved and expire)")
            exceptions.append(Exception_(
                id=x["id"], rule=x["rule"], identity=x["identity"].lower(), entitlement=x.get("entitlement", "*"),
                approved_by=x["approved_by"], reason=x["reason"], expires=parse_dt(x["expires"])))

    settings = dict(DEFAULT_SETTINGS)
    if paths["settings"].exists():
        settings.update(read_json(paths["settings"]))

    hashes = {p.name: sha256_file(p) for p in paths.values() if p.exists()}
    return Config(rules=rules, catalog=catalog, exceptions=exceptions, settings=settings, file_hashes=hashes)


def _validate_rules(rules: list[dict]) -> None:
    from .rules import RULE_TYPES   # late import: rules imports config types

    seen = set()
    for r in rules:
        rid = r.get("id")
        for k in ("id", "name", "type", "severity", "effect", "category"):
            if not r.get(k):
                raise ConfigError(f"rule {rid or '?'}: '{k}' is required")
        if rid in seen:
            raise ConfigError(f"duplicate rule id {rid}")
        seen.add(rid)
        if r["type"] not in RULE_TYPES:
            raise ConfigError(f"rule {rid}: unknown type {r['type']!r} (known: {', '.join(sorted(RULE_TYPES))})")
        if r["severity"] not in SEVERITY_ORDER:
            raise ConfigError(f"rule {rid}: severity must be one of {', '.join(SEVERITY_ORDER)}")
        if r["effect"] not in ("revoke", "flag"):
            raise ConfigError(f"rule {rid}: effect must be 'revoke' or 'flag'")
        if r["type"] == "sod":
            p = r.get("params", {})
            if not p.get("left") or not p.get("right"):
                raise ConfigError(f"rule {rid}: SoD rules need params.left and params.right capability lists")
            if p.get("revoke_side", "right") not in ("left", "right", "auto"):
                raise ConfigError(f"rule {rid}: revoke_side must be left, right or auto")
