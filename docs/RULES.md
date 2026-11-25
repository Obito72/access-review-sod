# Rules

Rules live in [`config/rules.json`](../config/rules.json). Each one names a **type**, which is the check implemented in `src/accessreview/rules.py`, plus its **params** (thresholds, departments, SoD capability pairs). It also has a **severity** and an **effect**:

- `revoke`: an open finding makes every entitlement it targets a **REVOKE** recommendation.
- `flag`: the access is recommended **KEEP**, but the line carries the finding and the remediation (e.g. register MFA). Use this for problems where removing the access is not the fix.

Set `"enabled": false` to switch a rule off. Several rules can share a type: SOD-001..003 all use `sod`.

| ID | Type | Default params | Severity | Effect | Targets |
|---|---|---|---|---|---|
| DORM-001 | `entra_inactive` | `days: 90` | high | revoke | the Entra sign-in (disable account) |
| DORM-002 | `aws_console_inactive` | `days: 90` | medium | revoke | the console password |
| DORM-003 | `aws_key_inactive` | `days: 90` | high | revoke | the access key |
| PRIV-001 | `privileged_outside_departments` | `allowed_departments: [IT, Security]` | high | revoke | each privileged entitlement |
| PRIV-002 | `standing_privileged_role` | `max_tier: 0` | high | flag | the permanent role |
| PRIV-003 | `aws_direct_privileged_policy` | – | high | revoke | the directly attached policy |
| PRIV-004 | `privileged_without_mfa` | – | critical | flag | the privileged entitlements |
| PRIV-005 | `peer_outlier` | `max_peer_share: 0.15, min_peer_group_size: 5, include_privileged: false` | medium | revoke | the outlier entitlement |
| PRIV-006 | `guest_privileged` | – | high | revoke | privileged or sensitive entitlements |
| LIFE-001 | `disabled_with_access` | – | critical | revoke | everything left, incl. AWS credentials |
| LIFE-002 | `orphan_account` | – | high | revoke | everything on the IAM user |
| LIFE-003 | `missing_manager` | – | low | flag | the account (review goes to fallback reviewer) |
| SOD-001 | `sod` | `left: [vendor-create], right: [payment-approve], revoke_side: auto` | critical | revoke | one side of the conflict |
| SOD-002 | `sod` | `left: [prod-deploy], right: [change-approve], revoke_side: auto` | high | revoke | one side |
| SOD-003 | `sod` | `left: [grant-access], right: [audit-review], revoke_side: left` | high | revoke | the grant-access side |

## Rule types in detail

**`entra_inactive`**: enabled Entra accounts only. Last activity is the later of `lastSignInDateTime` and `lastNonInteractiveSignInDateTime`. An account that never signed in is dormant once it is older than `days`. The limit is strict: exactly 90 days idle is not flagged, 91 is.

**`aws_console_inactive` / `aws_key_inactive`**: from the credential report. An active key that was never used is measured from `access_key_N_last_rotated`. A password that was never used is measured from the user's creation date.

**`privileged_outside_departments`**: active **members** (guests have PRIV-006) whose `department` is not in the list and who hold any entitlement the catalog marks `privileged`, including privilege inherited through an AWS group.

**`standing_privileged_role`**: Entra directory roles at or below `max_tier` with state `permanent` or `active` rather than `eligible`. The usual fix is converting to a PIM-eligible assignment, which is why the default effect is `flag`.

**`aws_direct_privileged_policy`**: privileged managed or inline policies attached to the IAM user itself. The same policy through a group is reviewed via the group.

**`privileged_without_mfa`**: Entra privilege with `isMfaRegistered = false`, or AWS privilege on a user with a console password and `mfa_active = false`. Access keys are not covered: MFA does not apply to them.

**`peer_outlier`**: peer group is the department (active members only). Share = holders in the department / department size. Lines under `max_peer_share` are outliers. Departments smaller than `min_peer_group_size` are skipped, as are birthright entitlements, privileged entitlements (unless `include_privileged`) and the account/credential rows.

**`guest_privileged`**: `userType = Guest` with entitlements the catalog marks `privileged` or `sensitive`.

**`disabled_with_access`**: the Entra account is disabled but group, role or app-role assignments, or AWS credentials and permissions, remain. AWS access keys keep working after the Entra account is disabled. This rule exists to catch that.

**`orphan_account`**: IAM users that matched no Entra identity. Correlation order is set by `aws_correlation` in `settings.json`: `tag:email`, `tag:employeeId`, `username` (IAM user name = UPN prefix). An orphan with no credentials or permissions left is not reported.

**`missing_manager`**: manager empty, not found, disabled, or the user themself. The packet goes to `fallback_reviewer`.

**`sod`**: compares **capabilities**, not entitlement names. The catalog maps entitlements to capabilities, so one rule covers an SAP app role, an Entra group and an AWS policy alike. If a person holds anything with a `left` capability and anything with a `right` capability, the finding targets the side chosen by `revoke_side`. With `auto`, that is the side whose access is less common in the person's department; ties go to `right`, which by convention is the control or approval duty.

## Exceptions

[`config/exceptions.json`](../config/exceptions.json) records approved risk acceptances. Each needs `id`, `rule`, `identity`, `approved_by`, `reason` and `expires`, optionally narrowed by an `entitlement` glob. A matching finding stays in the report with status `excepted` and drives no revocation. After `expires`, the exception is ignored, the finding is open again, and the run prints a warning.

## Adding a rule

1. A new SoD pair, threshold or department list needs no code: add an entry to `rules.json`, and capabilities to `entitlement-catalog.json` if needed.
2. A new kind of check: add a function to `rules.py` decorated with `@rule_type("name")` that returns `Finding`s, reference it from `rules.json`, and add the expected identities to `tests/test_rules.py`.

## After remediation

The demo applies every recommendation and re-analyses. These 8 findings remain, each for a reason:

| Finding | Why it is still open |
|---|---|
| PRIV-004 × 2 | `flag` rule: MFA must be registered by the user. Removing access isn't the fix |
| PRIV-002 × 1 | `flag` rule: converting to PIM eligibility is done in Entra PIM |
| LIFE-003 × 2 | the manager attribute has to be fixed in HR |
| LIFE-001 × 2 | the two dormant accounts were disabled, so their group memberships now show up as leaver residue for the next cycle (or the account is re-enabled if the person returns) |
| PRIV-005 × 1 | removing one of two CAB approvers in Engineering makes the remaining one a peer outlier. Peer rules move as access moves; the reviewer keeps it with a justification |

The SoD conflict under exception (priya.nair) also stays, with status `excepted`.
