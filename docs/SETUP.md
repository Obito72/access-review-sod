# Running it against a real tenant and AWS account

The offline demo needs nothing. These steps connect it to a real Microsoft Entra ID tenant and AWS account. Start with a test tenant and a sandbox AWS account.

## Prerequisites

| | Version |
|---|---|
| Python | 3.10 or later (no packages needed) |
| PowerShell | 7.2+ with `Microsoft.Graph.Authentication` (`Install-Module Microsoft.Graph.Authentication -Scope CurrentUser`) |
| AWS CLI | v2 |
| Entra ID licence | P1 for `signInActivity`; P2 for PIM eligibility (optional: without it, eligible roles aren't exported and all active roles count as permanent) |

## 1. Export from Entra ID (read-only)

**Interactive (delegated)**: quickest for a first run. The signed-in user needs directory read access plus sign-in logs, for example the **Global Reader** and **Reports Reader** roles.

```powershell
./scripts/export/Export-EntraAccess.ps1 -OutputPath ./data/prod
```

On first use you consent to these delegated scopes: `User.Read.All`, `AuditLog.Read.All`, `GroupMember.Read.All`, `RoleManagement.Read.Directory`, `Application.Read.All`.

**Scheduled (app-only)**:

1. Entra admin center → App registrations → New registration: `access-review-export`, single tenant.
2. Certificates & secrets → upload a certificate (keep the private key in the machine's certificate store or a key vault).
3. API permissions → Microsoft Graph → **Application** permissions: the same five as above → **Grant admin consent**.
4. Run:
   ```powershell
   ./scripts/export/Export-EntraAccess.ps1 -OutputPath ./data/prod -TenantId <tenant-id> -ClientId <app-id> -CertificateThumbprint <thumbprint>
   ```

All five permissions are read-only. The export script never writes to the tenant.

## 2. Export from AWS IAM (read-only)

1. Create an IAM role (or a user for a quick test) for the audit export and attach [`scripts/export/aws-readonly-policy.json`](../scripts/export/aws-readonly-policy.json): only `iam:GenerateCredentialReport`, `iam:GetCredentialReport`, `iam:GetAccountAuthorizationDetails`.
2. Configure a CLI profile for it (`aws configure sso` or `aws configure --profile audit`).
3. Export:
   ```bash
   AWS_PROFILE=audit ./scripts/export/export_aws_iam.sh ./data/prod
   ```
   On Windows: `$env:AWS_PROFILE='audit'; ./scripts/export/Export-AwsIam.ps1 -OutputPath ./data/prod`

**Linking IAM users to people**: tag each IAM user with `email` = their Entra UPN (or `employeeId`). Without tags the tool falls back to matching the IAM user name to the UPN prefix. Anything left unmatched is reported as an orphan (LIFE-002).

## 3. Fit the configuration to your environment

| File | What to change |
|---|---|
| `config/entitlement-catalog.json` | Your privileged directory roles and AWS policies (`privileged`, `tier`), sensitive groups, birthright groups, and the **capabilities** your SoD rules compare (which app roles or groups can create vendors, approve payments, deploy to prod, approve changes…) |
| `config/rules.json` | Thresholds (dormancy days, peer share), departments allowed privileged access, SoD pairs, `enabled`/`effect` per rule |
| `config/exceptions.json` | Remove the sample exceptions; add your approved risk acceptances (each needs an approver and expiry) |
| `config/settings.json` | `fallback_reviewer` (a governance mailbox), `approvers` (who may approve change plans), `approval_valid_hours` |

Check the result with `python -m accessreview rules`.

## 4. Run a campaign

```bash
python -m accessreview analyze --input data/prod --out reports/AR-20261201 --as-of 2026-12-01
```

Read the warnings: unmatched assignments and correlation conflicts are listed there. Open `reports/AR-20261201/index.html`, then send each manager their `recert/<name>.csv` and `.html`.

When the decision files are back in `recert/`:

```bash
python -m accessreview plan    --campaign reports/AR-20261201
python -m accessreview approve --campaign reports/AR-20261201 --approver <approver-upn>
python -m accessreview apply   --campaign reports/AR-20261201 --connector script
```

## 5. Run the remediation scripts

Review the generated scripts in `reports/AR-20261201/remediation/`, run them once as a dry run, then for real with an identity that has only the remediation permissions:

```powershell
# Entra: delegated scopes are requested by the script
./reports/AR-20261201/remediation/entra-remediation.ps1            # dry run
./reports/AR-20261201/remediation/entra-remediation.ps1 -Execute
```

```bash
# AWS: profile with scripts/export/aws-remediation-policy.json
AWS_PROFILE=iam-remediation ./reports/AR-20261201/remediation/aws-remediation.sh            # dry run
AWS_PROFILE=iam-remediation EXECUTE=1 ./reports/AR-20261201/remediation/aws-remediation.sh
```

Then export again and re-run `analyze` to confirm the findings have closed.

## Scheduling a monitoring run

A nightly run can alert on critical findings between campaigns:

```bash
python -m accessreview analyze --input data/prod --out reports/nightly --fail-on critical || notify-security-team
```

`--fail-on` returns exit code 3 when an open finding at or above that severity exists.

## Housekeeping

- `data/prod/` and `reports/` are git-ignored: they contain personal data. Keep them on encrypted storage with a retention policy.
- Keep `audit.jsonl` (or forward it to your SIEM) with the campaign evidence for auditors.
