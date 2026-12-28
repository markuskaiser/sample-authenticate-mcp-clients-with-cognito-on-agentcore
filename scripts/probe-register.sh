#!/usr/bin/env bash
# Registers one OAuth 2.0 client with an open DCR endpoint (RFC 7591 POST to
# $AUTH_DOMAIN/oauth2/register). Prints HTTP status and the client_id (or the
# error/error_description). Never prints a client_secret or the full response body.
#
# Usage: AUTH_DOMAIN=https://auth.example.com scripts/probe-register.sh <redirect-uri> [scope]
#   e.g. AUTH_DOMAIN=https://auth.example.com scripts/probe-register.sh \
#          http://localhost/oauth/callback \
#          'https://mcp.example.com/mcp/rentals.read https://mcp.example.com/mcp/rentals.write'
#
# Needs curl and python3.
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Usage: AUTH_DOMAIN=https://auth.example.com scripts/probe-register.sh <redirect-uri> [scope]

AUTH_DOMAIN is the managed login base URL (stack output LoginBaseUrl of the Identity stack).
  e.g. AUTH_DOMAIN=https://auth.example.com scripts/probe-register.sh \
         http://localhost/oauth/callback \
         'https://mcp.example.com/mcp/rentals.read https://mcp.example.com/mcp/rentals.write'
EOF
  exit 2
}
[[ $# -ge 1 && $# -le 2 ]] || usage
[[ "${1:-}" != "-h" && "${1:-}" != "--help" ]] || usage
if [[ -z "${AUTH_DOMAIN:-}" ]]; then
  echo "probe-register: AUTH_DOMAIN is required, e.g. AUTH_DOMAIN=https://auth.example.com" >&2
  usage
fi

AUTH_DOMAIN=${AUTH_DOMAIN%/}
REDIRECT_URI=$1
SCOPE=${2:-}

client_name="dcr-probe-$(date +%s)"

# Build the registration request body in memory using python3; avoids shell quoting pitfalls.
body=$(python3 -c "
import json, sys
redirect_uri, scope, name = sys.argv[1], sys.argv[2], sys.argv[3]
d = {
    'client_name': name,
    'redirect_uris': [redirect_uri],
    'token_endpoint_auth_method': 'none',
    'grant_types': ['authorization_code'],
}
if scope:
    d['scope'] = scope
print(json.dumps(d))
" "$REDIRECT_URI" "$SCOPE" "$client_name")

resp_body=$(mktemp)
trap 'rm -f "$resp_body"' EXIT

http_status=$(curl -sS -o "$resp_body" -w '%{http_code}' \
  -X POST "$AUTH_DOMAIN/oauth2/register" \
  -H 'Content-Type: application/json' \
  -d "$body")

echo "HTTP $http_status"

# Print only client_id or error fields — never client_secret or the full body.
python3 - "$resp_body" <<'EOF'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception:
    sys.exit(0)
if 'client_id' in d:
    print('client_id:', d['client_id'])
for key in ('error', 'error_description'):
    if key in d:
        print(f'{key}: {d[key]}')
EOF
