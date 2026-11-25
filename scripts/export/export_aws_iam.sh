#!/usr/bin/env bash
# Export AWS IAM users, credentials and permissions for the Access Review & SoD Analyzer. Read-only.
#
# Writes into OUTPUT_DIR (default ./data/prod):
#   aws_credential_report.csv        aws iam get-credential-report (decoded)
#   aws_authorization_details.json   aws iam get-account-authorization-details (users + groups)
#
# Needs AWS CLI v2 and only these permissions (see aws-readonly-policy.json):
#   iam:GenerateCredentialReport, iam:GetCredentialReport, iam:GetAccountAuthorizationDetails
#
# Usage:  AWS_PROFILE=audit ./scripts/export/export_aws_iam.sh [OUTPUT_DIR]
set -euo pipefail
OUT="${1:-./data/prod}"
mkdir -p "$OUT"

echo "Account: $(aws sts get-caller-identity --query Account --output text)"
echo "Generating credential report..."
for i in $(seq 1 30); do
  state=$(aws iam generate-credential-report --query State --output text)
  [ "$state" = "COMPLETE" ] && break
  sleep 2
done
[ "$state" = "COMPLETE" ] || { echo "Credential report not ready after 60s" >&2; exit 1; }

aws iam get-credential-report --query Content --output text | base64 --decode > "$OUT/aws_credential_report.csv"
echo "Credential report: $(($(wc -l < "$OUT/aws_credential_report.csv") - 1)) rows (incl. root)"

echo "Authorization details (users and groups)..."
aws iam get-account-authorization-details --filter User Group --output json > "$OUT/aws_authorization_details.json"
echo "Done: $OUT"
