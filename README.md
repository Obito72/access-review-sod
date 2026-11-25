# Access Review and SoD Analyzer

Access recertification for **Microsoft Entra ID** and **AWS IAM**. It reads user and entitlement exports from both systems and checks them against a rule file. It flags dormant accounts, excess privilege and **segregation-of-duties (SoD)** conflicts, then produces a recertification packet for each manager with a **KEEP or REVOKE** recommendation on every entitlement.

Nothing is changed without people. Reviewers record decisions, a separate approver signs off a hashed change plan, and only then can the plan be applied, once.

- **Ingests** the Entra user, group, directory-role (incl. PIM eligible) and app-role export, plus the unmodified AWS credential report and `get-account-authorization-details` output. AWS users are correlated to Entra identities by email tag, employeeId tag or user name. Unmatched IAM users are reported as orphans.
- **15 rules** in [`config/rules.json`](config/rules.json): dormant accounts and credentials, privileged access outside IT/Security, standing Global Admin, admin policies attached directly to IAM users, privilege without MFA, peer-group outliers, guests with sensitive access, leavers with residual access, orphaned IAM users, unroutable reviews, and 3 SoD pairs. Thresholds and SoD pairs are data, not code.
- **Recommendations** per manager as CSV (to fill in) and HTML (to read). Each line carries the reason, the risk and the rule IDs.
- **Human approval gate**: decisions → change plan (SHA-256) → independent approver confirms the hash → apply (generated Graph PowerShell / AWS CLI scripts, dry-run by default). Every step goes to a hash-chained audit log.
- **Python 3.10+, standard library only.** No packages to install.

```mermaid
flowchart LR
    E[(Entra ID)] -->|Export-EntraAccess.ps1<br/>Graph, read-only| X1[entra_users.csv<br/>entra_assignments.csv]
    A[(AWS IAM)] -->|export_aws_iam.sh<br/>read-only| X2[credential report<br/>authorization details]
    X1 & X2 --> C[Correlate identities]
    Cat[entitlement-catalog.json<br/>privileged / sensitive / capabilities] --> R
    C --> R[Rule engine<br/>rules.json + exceptions.json]
    R --> F[findings.csv / index.html]
    R --> P[Per-manager packets<br/>KEEP / REVOKE]
    P -->|reviewers fill in decision| D[Decisions]
    D --> PL[Change plan<br/>sha256]
    PL -->|approver confirms hash<br/>four-eyes| AP[Approval, 72 h]
    AP --> AX[Apply once:<br/>Graph PS + AWS CLI scripts]
    PL & AP & AX --> L[(audit.jsonl<br/>hash chain)]
```

## Try it in a minute (no tenant or AWS account needed)

```bash
python scripts/demo.py            # Windows: py scripts\demo.py
```

The demo analyses the 50 fictional sample identities, accepts the recommendations as every reviewer, plans, shows that `apply` is refused without approval, approves, applies to a copy of the exports and re-analyses it:

| Step | Result |
|---|---|
| Analyze | 50 identities (48 Entra incl. 2 guests, 20 IAM users, 2 of them orphaned); 241 review lines across 12 reviewers; **28 open findings** (6 critical, 17 high); **27 REVOKE** recommendations; 15 of 15 rules triggered; 1 SoD conflict under an approved exception; 1 expired exception reported |
| Plan | 27 changes, hash shown; status pending approval |
| Apply without approval | refused |
| Approve + apply (mock) | 27 changes applied to a copy |
| Re-analyze | **8 open findings**, 5 rules triggered (see [what is left and why](docs/RULES.md#after-remediation)) |
| Verify audit | hash chain intact |

Then open `reports/demo/AR-20261201/index.html` and a manager packet such as `recert/laura-bennett-contoso-com.html`.

![Campaign overview](docs/images/campaign-overview.png)

![Manager packet: REVOKE lines first, each with its reason](docs/images/manager-packet.png)

Run the tests (45 tests: each of the 15 rules against the expected identities, near misses, routing, the whole approval gate, tamper detection):

```bash
python -m unittest discover -s tests -t tests -v
```

## Results on the sample data (15 rules, 50 identities)

| Rule | What it catches | Flagged in sample |
|---|---|---|
| DORM-001 | Entra account idle > 90 days or never used | 2 (one 120 days idle, one never signed in) |
| DORM-002 | AWS console password unused > 90 days | 1 |
| DORM-003 | Active AWS access key unused > 90 days | 2 (one idle 200 days, one never used) |
| PRIV-001 | Privileged access outside IT/Security | 2 (Sales user with AWS AdministratorAccess, HR user with User Administrator) |
| PRIV-002 | Standing (non-PIM) tier-0 role | 1 permanent Global Admin *(the PIM-eligible one is not flagged)* |
| PRIV-003 | Admin policy attached directly to an IAM user | 4 |
| PRIV-004 | Privileged access without MFA | 3 |
| PRIV-005 | Access held by < 15% of the department | 2 |
| PRIV-006 | Guest with privileged or sensitive access | 2 |
| LIFE-001 | Disabled (leaver) account with access left | 2, one with an AWS key still in use |
| LIFE-002 | IAM user with no Entra owner | 2 |
| LIFE-003 | No valid manager to route the review to | 2 |
| SOD-001 | Create vendor + approve payment | 1 open, 1 under exception, 1 expired exception caught |
| SOD-002 | Deploy to prod + approve changes | 1 |
| SOD-003 | Grant access + audit access | 1 |

No false positives on the remaining identities, including the deliberate near misses (85 days idle against a 90-day limit, a key used 60 days ago, a PIM-eligible Global Admin). Rule details: [docs/RULES.md](docs/RULES.md).

## How a recommendation is made

Each revocable entitlement becomes one review line, routed to the person's manager. Leavers' managers still review their leftovers. If there is no valid manager, it goes to `fallback_reviewer`. Guests go to their sponsor. Nobody reviews their own access.

| Findings on the line | Recommendation |
|---|---|
| an open finding from a rule with `effect: revoke` | **REVOKE**, with the reason from every rule that fired |
| a finding covered by an unexpired exception | **KEEP**, citing the exception, approver and expiry |
| only `effect: flag` findings (e.g. no MFA, standing GA) | **KEEP**, with the required remediation |
| nothing | **KEEP**, with the evidence ("held by 6 of 9 in Finance", "birthright", ...) |

For SoD conflicts only one side is recommended for removal. `revoke_side` picks it: `left`, `right`, or `auto`. `auto` removes the duty that is less common in the person's department.

## The approval gate

```
accessreview analyze  --input data/prod --out reports/AR-20261201      # read-only
#   managers fill in recert/<their-name>.csv: decision = KEEP | REVOKE
accessreview plan     --campaign reports/AR-20261201                   # validates decisions, hashes the plan
accessreview approve  --campaign reports/AR-20261201 --approver grc.lead@contoso.com
accessreview apply    --campaign reports/AR-20261201 --connector script
accessreview verify-audit --campaign reports/AR-20261201
```

| Control | Enforced by |
|---|---|
| Only reviewer-marked REVOKE lines become changes; blank lines stay pending | `plan` |
| Keeping access the tool says to revoke needs a written justification | `plan` |
| Edited identities or entitlements, unknown IDs, a reviewer deciding someone else's line | `plan` rejects the whole batch |
| Approver must be in `approvers`, must not have made any decision in the plan, and must not be a subject of any change | `approve` |
| Approver types the first 8 characters of the plan's SHA-256 | `approve` |
| Approver list can't be changed after analysis | `approve` compares `settings.json` hash |
| Plan edited after approval, re-planned, rejected, approval expired (72 h), already applied | `apply` refuses |
| Generated scripts are dry runs until `-Execute` / `EXECUTE=1`; each embeds the plan hash and approver | `script` connector |
| Every step is recorded; editing a line breaks the chain | `audit.jsonl`, `verify-audit` |

Details: [docs/WORKFLOW.md](docs/WORKFLOW.md).

## Run it against your tenant and AWS account

Step by step: **[docs/SETUP.md](docs/SETUP.md)**. In short:

1. Entra: `scripts/export/Export-EntraAccess.ps1 -OutputPath data/prod` (read-only Graph permissions).
2. AWS: attach [`aws-readonly-policy.json`](scripts/export/aws-readonly-policy.json) to an audit role, then `scripts/export/export_aws_iam.sh data/prod`.
3. Edit `config/entitlement-catalog.json` (your privileged roles, sensitive groups, SoD capabilities), `config/settings.json` (fallback reviewer, approvers) and the thresholds in `config/rules.json`.
4. `python -m accessreview analyze --input data/prod --out reports/AR-$(date +%Y%m%d)`, then send each manager their packet.

## Repository layout

```
src/accessreview/
  ingest/entra.py, aws.py   export parsers;  ingest/__init__.py  AWS <-> Entra correlation
  config.py                 rule file / catalog / exceptions validation
  rules.py                  the 13 rule types behind the 15 rules
  recommend.py              KEEP/REVOKE per line, reviewer routing
  reports.py                findings, per-manager CSV + HTML, index.html
  workflow.py               plan -> approve -> apply gate
  connectors.py             Graph PowerShell / AWS CLI script generator, mock connector
  audit.py                  hash-chained audit log
  cli.py                    `python -m accessreview ...`
config/                     rules.json, entitlement-catalog.json, exceptions.json, settings.json
data/sample/                50 fictional identities (generated by scripts/generate_sample_data.py)
scripts/export/             read-only Entra and AWS exporters, IAM policies
scripts/demo.py             the offline end-to-end demo
tests/                      unittest suite (no dependencies)
docs/                       RULES, DESIGN, WORKFLOW, SETUP
```

## License

MIT
