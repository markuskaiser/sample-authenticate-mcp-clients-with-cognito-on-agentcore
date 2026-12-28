#!/usr/bin/env bash
# Creates a user in the sample's user pool with a verified e-mail address. Cognito e-mails the
# invitation with a temporary password itself, so this script never sees or prints a password;
# it prints the generated username and the user status only. The user sets a new password at the
# first sign-in on the managed login page.
#
# Changes AWS state (cognito-idp:AdminCreateUser). Needs the AWS CLI v2.
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Usage: scripts/create-test-user.sh <user-pool-id> <email>

user-pool-id is the stack output UserPoolId of the Identity stack. AWS_REGION (or the CLI
profile's region) must be the region of the user pool.
EOF
  exit 2
}
[[ $# -eq 2 ]] || usage

USER_POOL_ID=$1
EMAIL=$2

aws cognito-idp admin-create-user \
  --user-pool-id "$USER_POOL_ID" \
  --username "$EMAIL" \
  --user-attributes Name=email,Value="$EMAIL" Name=email_verified,Value=true \
  --desired-delivery-mediums EMAIL \
  --query 'User.[Username, UserStatus]' \
  --output text |
  while read -r username status; do
    echo "username: $username"
    echo "status:   $status"
  done
