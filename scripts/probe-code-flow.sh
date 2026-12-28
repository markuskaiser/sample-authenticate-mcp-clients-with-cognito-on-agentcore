#!/usr/bin/env bash
# Runs the authorization code flow with PKCE for a public client. The PKCE verifier is generated
# in memory with openssl and never written to disk. Prints the authorize URL for the user to open,
# reads the redirect URL the browser lands on (pasted by the user — the loopback listener may be
# absent; the URL is in the address bar), checks state, extracts the authorization code, and
# exchanges it at the token endpoint. Prints only the token endpoint's HTTP status and
# error/error_description. Never prints an access token, refresh token, ID token or the verifier.
#
# Usage: AUTH_DOMAIN=https://auth.example.com scripts/probe-code-flow.sh \
#          <client-id> <redirect-uri> <resource> [scope]
#   e.g. AUTH_DOMAIN=https://auth.example.com scripts/probe-code-flow.sh \
#          <client-id> http://localhost/oauth/callback https://mcp.example.com/mcp \
#          https://mcp.example.com/mcp/rentals.read
#   (only the read scope: a read-only token, which the rental tools refuse to rent with)
#
# Needs curl, openssl and python3.
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Usage: AUTH_DOMAIN=https://auth.example.com scripts/probe-code-flow.sh \
         <client-id> <redirect-uri> <resource> [scope]

AUTH_DOMAIN is the managed login base URL (stack output LoginBaseUrl of the Identity stack).
  e.g. AUTH_DOMAIN=https://auth.example.com scripts/probe-code-flow.sh \
         <client-id> http://localhost/oauth/callback https://mcp.example.com/mcp \
         https://mcp.example.com/mcp/rentals.read
  (only the read scope: a read-only token, which the rental tools refuse to rent with)
EOF
  exit 2
}
[[ $# -ge 3 && $# -le 4 ]] || usage
[[ "${1:-}" != "-h" && "${1:-}" != "--help" ]] || usage
if [[ -z "${AUTH_DOMAIN:-}" ]]; then
  echo "probe-code-flow: AUTH_DOMAIN is required, e.g. AUTH_DOMAIN=https://auth.example.com" >&2
  usage
fi

AUTH_DOMAIN=${AUTH_DOMAIN%/}
CLIENT_ID=$1
REDIRECT_URI=$2
RESOURCE=$3
SCOPE=${4:-}

# Generate the PKCE verifier and S256 challenge in memory; never written to disk.
verifier=$(openssl rand -base64 48 | tr -d '=+/\n' | cut -c1-64)
challenge=$(printf '%s' "$verifier" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')
state=$(openssl rand -hex 8)

# Build the authorize URL with all parameters.
authorize_url=$(python3 -c "
import sys, urllib.parse
client_id, redirect_uri, state, challenge, resource, scope, auth_domain = sys.argv[1:]
params = {
    'response_type': 'code',
    'client_id': client_id,
    'redirect_uri': redirect_uri,
    'state': state,
    'code_challenge': challenge,
    'code_challenge_method': 'S256',
    'resource': resource,
}
if scope:
    params['scope'] = scope
print(auth_domain + '/oauth2/authorize?' + urllib.parse.urlencode(params))
" "$CLIENT_ID" "$REDIRECT_URI" "$state" "$challenge" "$RESOURCE" "$SCOPE" "$AUTH_DOMAIN")

echo "== Authorize URL (open in a browser and sign in):"
echo "$authorize_url"
echo
echo "After sign-in your browser will redirect to: $REDIRECT_URI"
echo "(The loopback listener may be absent; the full URL will be in the address bar.)"
echo
printf 'Paste the full redirect URL here: '
read -r redirect_url

# Check state and extract code or error from the redirect URL.
parse_result=$(python3 -c "
import sys, urllib.parse
url, expected_state = sys.argv[1], sys.argv[2]
qs = urllib.parse.urlparse(url).query
params = urllib.parse.parse_qs(qs, keep_blank_values=True)
state = params.get('state', [''])[0]
if state != expected_state:
    print('state_error:' + expected_state + ':' + state)
    sys.exit(0)
error = params.get('error', [''])[0]
if error:
    desc = params.get('error_description', [''])[0]
    print('redirect_error:' + error + ':' + desc)
    sys.exit(0)
code = params.get('code', [''])[0]
if not code:
    print('no_code:')
    sys.exit(0)
print('ok:' + code)
" "$redirect_url" "$state")

case "${parse_result%%:*}" in
  state_error)
    expected="${parse_result#*:}"; expected="${expected%:*}"
    got="${parse_result##*:}"
    echo "ERROR: state mismatch (expected $expected, got $got)" >&2
    exit 1
    ;;
  redirect_error)
    rest="${parse_result#*:}"
    err="${rest%:*}"
    desc="${rest#*:}"
    echo "error: $err"
    [[ -n "$desc" ]] && echo "error_description: $(python3 -c "import urllib.parse,sys; print(urllib.parse.unquote_plus(sys.argv[1]))" "$desc")"
    exit 0
    ;;
  no_code)
    echo "ERROR: no code in redirect URL" >&2
    exit 1
    ;;
esac
code="${parse_result#ok:}"

echo
echo "== Token exchange"
# Build the form-encoded body and pipe it straight into curl; the verifier goes as a python3
# argument (not a curl argument and not on disk) and is included only in the encoded body piped
# via stdin.
result=$(python3 -c "
import json, subprocess, sys, urllib.parse
code, redirect_uri, client_id, verifier, auth_domain = sys.argv[1:]
body = urllib.parse.urlencode({
    'grant_type': 'authorization_code',
    'code': code,
    'redirect_uri': redirect_uri,
    'client_id': client_id,
    'code_verifier': verifier,
})
proc = subprocess.run(
    ['curl', '-sS', '-w', '%{http_code}', '-X', 'POST',
     auth_domain + '/oauth2/token',
     '-H', 'Content-Type: application/x-www-form-urlencoded',
     '--data-binary', '@-'],
    input=body.encode(),
    capture_output=True,
)
raw = proc.stdout
# -w '%{http_code}' appends the 3-digit status code after the response body.
http_status = raw[-3:].decode()
resp_bytes = raw[:-3]
print('HTTP', http_status)
# Print only error fields; never tokens.
try:
    d = json.loads(resp_bytes)
    for key in ('error', 'error_description'):
        if key in d:
            print(f'{key}: {d[key]}')
except Exception:
    pass
" "$code" "$REDIRECT_URI" "$CLIENT_ID" "$verifier" "$AUTH_DOMAIN")

printf '%s\n' "$result"
