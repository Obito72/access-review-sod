<#
.SYNOPSIS
    Windows equivalent of export_aws_iam.sh. Read-only. Needs AWS CLI v2 on PATH.
.EXAMPLE
    $env:AWS_PROFILE = 'audit'; ./scripts/export/Export-AwsIam.ps1 -OutputPath ./data/prod
#>
[CmdletBinding()]
param([string]$OutputPath = './data/prod')
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $OutputPath | Out-Null

Write-Host "Account: $(aws sts get-caller-identity --query Account --output text)"
$state = ''
for ($i = 0; $i -lt 30 -and $state -ne 'COMPLETE'; $i++) {
    $state = aws iam generate-credential-report --query State --output text
    if ($state -ne 'COMPLETE') { Start-Sleep -Seconds 2 }
}
if ($state -ne 'COMPLETE') { throw 'Credential report not ready after 60s' }

$b64 = aws iam get-credential-report --query Content --output text
[IO.File]::WriteAllBytes((Join-Path (Resolve-Path $OutputPath) 'aws_credential_report.csv'), [Convert]::FromBase64String($b64))

aws iam get-account-authorization-details --filter User Group --output json |
    Set-Content -Path (Join-Path $OutputPath 'aws_authorization_details.json') -Encoding utf8
Write-Host "Done: $OutputPath"
if ($LASTEXITCODE) { exit $LASTEXITCODE }
