#!/usr/bin/env bash
# Lists managed login events (OAuth2_Authorize_GET, login_POST, Token_POST, Register_POST) from
# CloudTrail with the OAuth parameters that matter for MCP: resource, scope, grant type, redirect
# URI and PKCE method. Cognito hides state and code_challenge; delivery takes a few minutes.
# Shows only the events of USER_POOL_ID: CloudTrail returns the events of every user pool in the
# account and region. The AWS CLI pages through all events since start-time: the API calls of
# the DCR reaper alone add several events per minute.
# Read-only (cloudtrail:LookupEvents); prints no token or secret.
#
# Needs the AWS CLI v2 and jq.
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Usage: AWS_REGION=<region> USER_POOL_ID=<user-pool-id> scripts/managed-login-trail.sh [start-time]

start-time is an ISO 8601 UTC time such as 2026-01-31T12:00:00Z; default: 60 minutes ago.
AWS_REGION is the region of the user pool; USER_POOL_ID is the UserPoolId output of the Identity stack.
EOF
  exit 2
}
[[ $# -le 1 ]] || usage
[[ "${1:-}" != "-h" && "${1:-}" != "--help" ]] || usage
if [[ -z "${AWS_REGION:-}" ]]; then
  echo "managed-login-trail: AWS_REGION is required, e.g. AWS_REGION=eu-central-1" >&2
  usage
fi
if [[ -z "${USER_POOL_ID:-}" ]]; then
  echo "managed-login-trail: USER_POOL_ID is required (the UserPoolId output)" >&2
  usage
fi

# GNU date (Linux) first, then BSD date (macOS).
default_start() {
  date -u -d '-60 min' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v-60M +%Y-%m-%dT%H:%M:%SZ
}
START=${1:-$(default_start)}

aws cloudtrail lookup-events --region "$AWS_REGION" \
  --lookup-attributes AttributeKey=EventSource,AttributeValue=cognito-idp.amazonaws.com \
  --start-time "$START" --output json |
  jq -r --arg pool "$USER_POOL_ID" '.Events | reverse | .[].CloudTrailEvent | fromjson
    | select(.additionalEventData.userPoolId == $pool)
    | select(.eventName | test("^(OAuth2_Authorize_GET|login_POST|Token_POST|Register_POST)$"))
    | [.eventTime, .eventName,
       (.additionalEventData.responseParameters.status | tostring),
       .additionalEventData.clientId,
       (.additionalEventData.requestParameters
          | {resource, scope, grant_type, redirect_uri, code_challenge_method} | tostring)]
    | @tsv'
