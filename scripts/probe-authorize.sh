#!/usr/bin/env bash
# Sends one authorize request the way an MCP client does (PKCE S256 plus the RFC 8707 resource)
# and prints where Cognito redirects. A redirect to /login means the request passed validation;
# a redirect to the callback with error=... shows why Cognito refused it. When Cognito returns a
# non-redirect response (for example because a CIMD metadata fetch failed), the script prints the
# HTTP status and a body excerpt without secrets instead. Nobody signs in, and the script prints
# no token or secret.
#
# Needs curl and openssl.
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Usage: AUTH_DOMAIN=https://auth.example.com scripts/probe-authorize.sh <client-id> <redirect-uri> <resource> [scope]

AUTH_DOMAIN is the managed login base URL (stack output LoginBaseUrl of the Identity stack).
  e.g. AUTH_DOMAIN=https://auth.example.com scripts/probe-authorize.sh <client-id> \
         https://claude.ai/api/mcp/auth_callback https://mcp.example.com/mcp \
         'https://mcp.example.com/mcp/rentals.read https://mcp.example.com/mcp/rentals.write'
EOF
  exit 2
}
[[ $# -ge 3 && $# -le 4 ]] || usage
[[ "${1:-}" != "-h" && "${1:-}" != "--help" ]] || usage
if [[ -z "${AUTH_DOMAIN:-}" ]]; then
  echo "probe-authorize: AUTH_DOMAIN is required, e.g. AUTH_DOMAIN=https://auth.example.com" >&2
  usage
fi

AUTH_DOMAIN=${AUTH_DOMAIN%/}
CLIENT_ID=$1
REDIRECT_URI=$2
RESOURCE=$3
SCOPE=${4:-}

verifier=$(openssl rand -base64 48 | tr -d '=+/\n' | cut -c1-64)
challenge=$(printf '%s' "$verifier" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')

args=(
  --data-urlencode response_type=code
  --data-urlencode "client_id=$CLIENT_ID"
  --data-urlencode "redirect_uri=$REDIRECT_URI"
  --data-urlencode state=probe
  --data-urlencode "code_challenge=$challenge"
  --data-urlencode code_challenge_method=S256
  --data-urlencode "resource=$RESOURCE"
)
if [[ -n "$SCOPE" ]]; then
  args+=(--data-urlencode "scope=$SCOPE")
fi

headers_file=$(mktemp)
resp_body=$(mktemp)
trap 'rm -f "$headers_file" "$resp_body"' EXIT

http_status=$(curl -sS -D "$headers_file" -o "$resp_body" -w '%{http_code}' \
  -G "$AUTH_DOMAIN/oauth2/authorize" "${args[@]}")

location=$(grep -i '^[Ll]ocation:' "$headers_file" | tr -d '\r' | sed 's/^[Ll]ocation: //' | head -1)

# Non-redirect: Cognito answered without a Location header (e.g. a CIMD metadata fetch error
# returns a non-3xx response). Print the status and a body excerpt (never secret values).
if [[ -z "$location" ]]; then
  echo "NO REDIRECT (HTTP $http_status):"
  head -c 512 "$resp_body" | tr -d '\000'
  echo
  exit 0
fi

case "$location" in
  "$AUTH_DOMAIN"/login*) echo "OK: login page" ;;
  # Unknown client or redirect URI: Cognito shows its own error page instead of redirecting.
  "$AUTH_DOMAIN"/error*) echo "REFUSED (error page): ${location#*\?}" ;;
  *error_description=*)
    echo "REFUSED: $(printf '%s' "$location" | sed -E 's/.*[?&]error_description=([^&]*).*/\1/' | tr '+' ' ')"
    ;;
  *) echo "UNEXPECTED: $location" ;;
esac
