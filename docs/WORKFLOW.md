# Review and approval workflow

```
analyze ──► recert/*.csv ──► (reviewers) ──► plan ──► approve ──► apply ──► verify-audit
read-only    one per reviewer   KEEP/REVOKE    hashed    4-eyes     once
```

Every command writes into one campaign folder:

| File | Written by | Contents |
|---|---|---|
| `campaign.json` | analyze | as-of date, SHA-256 of every input and config file, correlation results, warnings |
| `findings.csv` / `findings.json` | analyze | every finding with evidence |
| `review-lines.json` | analyze | the authoritative list of review lines (the plan is checked against it) |
| `recert/<reviewer>.csv` / `.html` | analyze | the packet each reviewer works on |
| `index.html`, `summary.json` | analyze | campaign overview |
| `change-plan.json` | plan | the changes, counts, decision-file hashes and the plan's SHA-256 |
| `approval.json` | approve | approver, decision, time, expiry, plan hash |
| `applied.json` | apply | connector, results per change |
| `remediation/` or `after/` | apply | generated scripts, or the remediated copy of the exports (mock) |
| `audit.jsonl` | all | hash-chained event log |

## 1. Reviewers decide

Each reviewer gets `recert/<their-upn>.csv` and the matching HTML page. They fill in two columns and change nothing else:

| Column | Value |
|---|---|
| `decision` | `KEEP` or `REVOKE` (blank = not decided yet) |
| `decision_comment` | required when keeping a line the tool recommends revoking; recommended for every override |

In production you would collect these through a form or ticket rather than by e-mailing CSVs. The tool only needs the CSV back in `recert/` (or a folder passed with `--decisions`).

## 2. `plan`

`plan` reads every decision file and refuses the whole batch if any line:

- has an unknown `review_id`,
- is decided in a file of a different reviewer than the one it was routed to,
- has its `identity` or `entitlement` edited,
- has a decision other than KEEP/REVOKE,
- keeps a REVOKE recommendation without a comment,
- is decided twice.

Lines without a decision stay **pending** and are not in the plan (`--require-complete` refuses instead). Only `REVOKE` decisions become changes. The plan records the hash of each decision file and of `review-lines.json`, then hashes itself (canonical JSON, SHA-256). Re-running `plan` after more decisions come in produces a new hash, and any earlier approval no longer matches.

## 3. `approve`

```
accessreview approve --campaign reports/AR-20261201 --approver grc.lead@contoso.com
Type the first 8 characters of the plan hash (4dc5…) to approve 27 change(s):
```

- The approver must be listed in `settings.json` → `approvers` (if the list is not empty).
- `settings.json` must be unchanged since `analyze`, so nobody can add themself as an approver mid-campaign.
- **Four-eyes:** the approver may not be the reviewer of any change in the plan, nor the subject of any change.
- The approver confirms by typing the hash prefix, or passes `--confirm` for a scripted but still named approval.
- `--reject --comment "…"` records a rejection; `apply` will then refuse.
- An approval is valid for `approval_valid_hours` (default 72).

The approver's name is what they type. On a shared workstation that is an assertion, not authentication. Run `approve` from a pipeline step that requires an authenticated manual approval (GitHub environments with required reviewers, Azure DevOps approvals), or from a ticketing workflow, to bind it to a real identity. The OS user is recorded alongside.

## 4. `apply`

`apply` re-verifies the plan hash, the review-lines hash, the approval (same hash, `approved`, not expired) and that the plan has not been applied before. Then it hands the plan to a connector:

**`--connector script` (default)** writes `remediation/entra-remediation.ps1` and `remediation/aws-remediation.sh`. Both start with the campaign, plan hash and approver. Both are **dry runs** unless run with `-Execute` or `EXECUTE=1`, and they log every change. This keeps the analyzer itself free of write permissions. The operator runs the scripts with an identity that has only the remediation permissions:

| Entra change | Command | Graph permission |
|---|---|---|
| group membership | `Remove-MgGroupMemberDirectoryObjectByRef` | `GroupMember.ReadWrite.All` |
| active/permanent role | `Remove-MgRoleManagementDirectoryRoleAssignment` | `RoleManagement.ReadWrite.Directory` |
| PIM-eligible role | `New-MgRoleManagementDirectoryRoleEligibilityScheduleRequest` (`adminRemove`) | `RoleEligibilitySchedule.ReadWrite.Directory` |
| app role | `Remove-MgUserAppRoleAssignment` | `AppRoleAssignment.ReadWrite.All` |
| dormant account | `Update-MgUser -AccountEnabled:$false` + `Revoke-MgUserSignInSession` | `User.EnableDisableAccount.All`, `User.RevokeSessions.All` |

| AWS change | Command |
|---|---|
| IAM group | `aws iam remove-user-from-group` |
| managed policy | `aws iam detach-user-policy` |
| inline policy | `aws iam delete-user-policy` |
| console password | `aws iam delete-login-profile` |
| access key | `aws iam update-access-key --status Inactive` (deactivated, not deleted, so it can be restored) |

IAM policy for the operator: [`scripts/export/aws-remediation-policy.json`](../scripts/export/aws-remediation-policy.json).

**`--connector mock`** applies the plan to a copy of the input exports in `after/`, so you can re-run `analyze` on it. Used by the demo and tests.

## 5. Audit log

Each line of `audit.jsonl` is `{at, event, actor, data, prev, hash}`, where `hash` = SHA-256 of the entry including `prev`. `verify-audit` recomputes the chain and names the first edited or removed line. Events: `analyze` (input and config hashes, counts), `plan` (hash, counts), `approved` / `rejected` (approver, comment), `apply` (connector, result counts). Ship the file to your SIEM or to WORM storage for retention. The chain shows tampering; it does not stop someone deleting the whole file.
