"""Rule-file validation, catalog inheritance and export parsing."""
import json
import unittest
from datetime import datetime, timezone

from helpers import CampaignTestCase

from accessreview.config import ConfigError, load_config
from accessreview.ingest import load_dataset
from accessreview.ingest.entra import ExportError
from accessreview.model import Account, Entitlement, Identity
from accessreview.rules import Context, RULE_TYPES
from accessreview.util import parse_dt


class RuleFileValidation(CampaignTestCase):
    def write_rules(self, rules):
        (self.config / "rules.json").write_text(json.dumps({"rules": rules}), encoding="utf-8")

    def base(self, **kw):
        r = {"id": "X-1", "name": "x", "category": "c", "type": "entra_inactive", "severity": "high", "effect": "revoke"}
        r.update(kw)
        return r

    def test_valid(self):
        self.write_rules([self.base()])
        self.assertEqual(len(load_config(self.config).rules), 1)

    def test_invalid_rules(self):
        cases = {
            "unknown type": [self.base(type="nope")],
            "bad severity": [self.base(severity="urgent")],
            "bad effect": [self.base(effect="delete")],
            "duplicate": [self.base(), self.base()],
            "missing name": [self.base(name="")],
            "sod without sides": [self.base(type="sod", params={"left": ["a"]})],
            "sod bad side": [self.base(type="sod", params={"left": ["a"], "right": ["b"], "revoke_side": "both"})],
        }
        for label, rules in cases.items():
            with self.subTest(label):
                self.write_rules(rules)
                with self.assertRaises(ConfigError):
                    load_config(self.config)

    def test_exception_must_expire_and_be_approved(self):
        path = self.config / "exceptions.json"
        doc = json.loads(path.read_text(encoding="utf-8"))
        del doc["exceptions"][0]["expires"]
        path.write_text(json.dumps(doc), encoding="utf-8")
        with self.assertRaises(ConfigError):
            load_config(self.config)

    def test_every_rule_type_is_used_by_the_shipped_rule_file(self):
        types = {r["type"] for r in load_config(self.config).rules}
        self.assertEqual(types, set(RULE_TYPES))


class Ingest(CampaignTestCase):
    def test_group_inherits_policy_metadata(self):
        cfg = load_config(self.config)
        ds = load_dataset(self.data, cfg.settings)
        ava = ds.identities["ava.thompson@contoso.com"]
        grp = next(e for e in ava.entitlements if e.name == "Platform-Admins")
        cfg.classify(grp)
        self.assertTrue(grp.privileged)
        self.assertIn("grant-access", grp.capabilities)
        self.assertEqual(grp.grants, ["aws:policy:AdministratorAccess"])

    def test_root_account_ignored(self):
        ds = load_dataset(self.data, load_config(self.config).settings)
        self.assertFalse(any("root" in k for k in ds.identities))

    def test_missing_column(self):
        p = self.data / "entra_users.csv"
        lines = p.read_text(encoding="utf-8").splitlines()
        lines[0] = lines[0].replace("accountEnabled", "enabled")
        p.write_text("\n".join(lines) + "\n", encoding="utf-8")
        with self.assertRaises(ExportError):
            load_dataset(self.data, {})

    def test_entra_only(self):
        for f in ("aws_credential_report.csv", "aws_authorization_details.json"):
            (self.data / f).unlink()
        ds = load_dataset(self.data, {})
        self.assertEqual(len(ds.identities), 48)
        self.assertTrue(any("AWS IAM not reviewed" in w for w in ds.warnings))

    def test_timestamp_parsing(self):
        self.assertEqual(parse_dt("2026-01-02T03:04:05Z"), datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc))
        self.assertEqual(parse_dt("2026-01-02T03:04:05+00:00").tzinfo, timezone.utc)
        for empty in ("", "N/A", "no_information", "not_supported", None):
            self.assertIsNone(parse_dt(empty))


class Boundaries(unittest.TestCase):
    """Thresholds are strict: exactly N days idle is not dormant, N+1 is."""

    def ctx_for(self, idle_days):
        as_of = datetime(2026, 12, 1, 23, 59, tzinfo=timezone.utc)
        from datetime import timedelta
        last = as_of - timedelta(days=idle_days)
        ident = Identity(key="u@x.com", display_name="U", upn="u@x.com",
                         entra=Account(system="entra", username="u@x.com", enabled=True,
                                       created=as_of - timedelta(days=1000), last_activity=last))
        ident.entitlements.append(Entitlement(eid="a", identity_key="u@x.com", system="entra", etype="account", name="sign-in"))
        return Context(identities={ident.key: ident}, as_of=as_of, settings={})

    def test_dormant_boundary(self):
        rule = {"id": "D", "name": "d", "category": "c", "severity": "high", "effect": "revoke", "params": {"days": 90}}
        self.assertEqual(RULE_TYPES["entra_inactive"](rule, self.ctx_for(90)), [])
        self.assertEqual(len(RULE_TYPES["entra_inactive"](rule, self.ctx_for(91))), 1)


if __name__ == "__main__":
    unittest.main()
