# Design notes

## Goals

1. **Explainable**: every recommendation states which rule fired and on what evidence (days idle, peer share, the two sides of a conflict).
2. **Policy as data**: thresholds, privileged roles, sensitive groups and SoD pairs are JSON a GRC analyst can review in a pull request, not code.
3. **Read-only by default**: analysis never needs write permissions. Changes only happen after people decide and approve, and the tool itself only generates the scripts.
4. **Reproducible**: `--as-of` fixes the review date. `campaign.json` stores the hash of every input and config file, so a campaign can be re-run and checked later.
5. **No dependencies**: Python standard library only, so it runs on a locked-down jump host.

## Pipeline

```
exports ─► ingest (per source) ─► correlate ─► classify (catalog) ─► rules ─► exceptions ─► recommend ─► reports
```

**Normalised model** (`model.py`). Every source becomes `Identity` → `Account` (one per system) → `Entitlement`. Accounts and credentials are entitlements too (`account`, `loginProfile`, `accessKey`), so "disable this dormant account" and "deactivate this key" are review lines like any group membership.

**Correlation** (`ingest/__init__.py`). Entra is the authoritative identity source. Each IAM user is matched to an Entra identity using the methods in `aws_correlation`, in order: the `email` tag, the `employeeId` tag, then the IAM user name against the UPN prefix. If a second IAM user matches someone who already has one, it is treated as unmatched rather than merged silently. Unmatched IAM users become their own identity (`aws:<name>`, type `Unmatched`) and LIFE-002 reports them.

**Inheritance**. Access that arrives through a group stays attached to the group row: AWS group policies, and Entra app roles assigned to a group. The group inherits the policy's catalog metadata. Revoking the group is the remediation, and there is no separate "inherited" line that can't be acted on.

**Catalog** (`entitlement-catalog.json`). Globs on `<system>:<type>:<name>` assign `privileged`, `sensitive`, `birthright`, `tier` and `capabilities`. SoD rules use capabilities, which is what makes `SAP ERP/AP.Payment.Approve` (an app role) and a hypothetical `SG-AP-Release` group equivalent.

**Rules** (`rules.py`). Small functions keyed by `type`, each returning `Finding`s that point at entitlement IDs. They share a `Context` with a lazily built peer index (department → entitlement → holders). Active members only, so leavers don't distort the peer baseline.

**Recommendations** (`recommend.py`). One line per revocable entitlement (direct assignments that are not already disabled). REVOKE requires an open finding with `effect: revoke`. Lines are routed to the manager, or to the fallback reviewer when the manager is missing, disabled or the person themself.

## Error handling

| Situation | Behaviour |
|---|---|
| Required export column missing | stops with the column name, before any rule runs |
| Row without a UPN, duplicate user, assignment for an unknown user, unknown assignment type | row skipped, warning in output and `campaign.json` |
| No AWS export | Entra-only review, warning |
| IAM user in authorization details but not the credential report | permissions reviewed, credential checks skipped, warning |
| Invalid rule file (unknown type, duplicate ID, bad severity/effect, SoD without sides) | stops before loading data |
| Exception without approver or expiry | stops; expired exception → warning, finding stays open |

Exit codes: `0` ok, `1` input/config error, `2` workflow refused (validation, approval), `3` `--fail-on` threshold reached (for scheduled runs that should alert).

## Security considerations

- The exporters use read-only permissions. The analyzer holds no credentials.
- Remediation scripts run under a separate identity with only the remove/disable permissions they need ([WORKFLOW.md](WORKFLOW.md)).
- Access keys are deactivated, not deleted; accounts are disabled, not deleted. Both are reversible.
- Exports contain personal data: `.gitignore` excludes `data/prod/` and `reports/`.
- The approval binds a name to a plan hash. Bind it to an authenticated identity by running `approve` in a CI environment with required reviewers (see WORKFLOW.md).

## Limitations and next steps

- Peer analysis groups by department only; job title or org-chart distance would cut false positives in large departments.
- The Entra export uses direct group memberships. Nested groups are not expanded yet (`transitiveMemberOf` is the next step).
- AWS coverage is IAM users and groups. IAM Identity Center permission sets and cross-account roles are not reviewed yet; nor are role trust policies.
- Last use is known per account and per credential, not per group, so "unused entitlement" detection relies on account dormancy. AWS IAM Access Advisor (`generate-service-last-accessed-details`) would give per-policy usage.
- Decisions travel as CSV. A web form, or Entra ID Governance access reviews via Graph, would replace that in production.
