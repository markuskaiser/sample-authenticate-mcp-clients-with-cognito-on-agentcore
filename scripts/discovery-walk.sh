#!/usr/bin/env bash
# Walks the discovery chain an MCP client follows:
#   1. 401 challenge of the MCP URL (WWW-Authenticate with resource_metadata and scope)
#   2. protected resource metadata (RFC 9728)
#   3. authorization server metadata (RFC 8414 first, then OpenID Connect discovery)
# and also checks the protected resource metadata that the gateway itself serves at the well-known
# path on the MCP origin. Sends no token and prints no secret.
#
# Usage: scripts/discovery-walk.sh <MCP URL>
#   e.g. scripts/discovery-walk.sh https://mcp.example.com/mcp
#        scripts/discovery-walk.sh https://mcp.example.com/runtime/mcp
#
# Needs curl and python3.
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Usage: scripts/discovery-walk.sh <MCP URL>

Walks the MCP discovery chain (401 challenge, RFC 9728, RFC 8414 / OpenID Connect) for the URL.
  e.g. scripts/discovery-walk.sh https://mcp.example.com/mcp
       scripts/discovery-walk.sh https://mcp.example.com/runtime/mcp
EOF
  exit 2
}
[[ $# -eq 1 ]] || usage

MCP_URL=$1
origin=$(printf '%s' "$MCP_URL" | sed -E 's#^(https://[^/]+).*#\1#')
path=$(printf '%s' "$MCP_URL" | sed -E 's#^https://[^/?]+([^?]*).*#\1#')

# Pretty-prints JSON from stdin; prints the raw text if it is not JSON.
pretty() {
  local text
  text=$(cat)
  printf '%s\n' "$text" | python3 -m json.tool 2>/dev/null || printf '%s\n' "$text"
}

echo "== 1. 401 challenge: POST $MCP_URL without token"
headers=$(curl -sS -i -o /dev/null -D - -X POST "$MCP_URL" \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | tr -d '\r')
printf '%s\n' "$headers" | grep -i '^\(HTTP\|www-authenticate\)' || true

# The challenge names the metadata location; without it, use the RFC 9728 path.
prm_url=$(printf '%s\n' "$headers" | sed -nE 's/^[Ww][Ww][Ww]-[Aa]uthenticate:.*resource_metadata="([^"]+)".*/\1/p' | head -1)
prm_url=${prm_url:-"$origin/.well-known/oauth-protected-resource$path"}

echo
echo "== 2. protected resource metadata: $prm_url"
prm=$(curl -sS "$prm_url")
printf '%s\n' "$prm" | pretty

issuer=$(printf '%s' "$prm" | python3 -c 'import json,sys; print(json.load(sys.stdin)["authorization_servers"][0])')
as_origin=$(printf '%s' "$issuer" | sed -E 's#^(https://[^/]+).*#\1#')
as_path=$(printf '%s' "$issuer" | sed -E 's#^https://[^/]+##')

echo
echo "== 3. authorization server metadata for $issuer (in the order MCP clients try)"
as_doc_url=""
for url in "$as_origin/.well-known/oauth-authorization-server$as_path" \
  "$as_origin/.well-known/openid-configuration$as_path" \
  "$issuer/.well-known/openid-configuration"; do
  code=$(curl -sS -o /dev/null -w '%{http_code}' "$url")
  printf '%s  %s\n' "$code" "$url"
  if [[ -z "$as_doc_url" && "$code" == 200 ]]; then
    as_doc_url=$url
  fi
done

if [[ -n "$as_doc_url" ]]; then
  echo
  echo "== fields MCP clients look at ($as_doc_url)"
  curl -sS "$as_doc_url" | python3 -c '
import json, sys
d = json.load(sys.stdin)
for key in ("issuer", "authorization_endpoint", "token_endpoint", "code_challenge_methods_supported",
            "registration_endpoint", "client_id_metadata_document_supported",
            "token_endpoint_auth_methods_supported", "scopes_supported",
            "authorization_response_iss_parameter_supported"):
    print(key + ":", d.get(key, "<missing>"))'
fi

echo
echo "== 4. protected resource metadata served by the origin (RFC 9728 well-known path)"
prm_well_known="$origin/.well-known/oauth-protected-resource"
for url in "$prm_well_known" "$prm_well_known$path"; do
  body_file=$(mktemp)
  trap 'rm -f "$body_file"' EXIT
  code=$(curl -sS -o "$body_file" -w '%{http_code}' "$url")
  printf '%s  %s\n' "$code" "$url"
  if [[ "$code" == 200 ]]; then
    pretty <"$body_file"
  fi
done

echo
echo "== RFC 8414 document at the MCP origin: $origin/.well-known/oauth-authorization-server"
as_body=$(mktemp)
trap 'rm -f "$as_body"' EXIT
code=$(curl -sS -o "$as_body" -w '%{http_code}' "$origin/.well-known/oauth-authorization-server")
echo "HTTP $code"
pretty <"$as_body"
