#!/usr/bin/env bash
# Decodes the access token that mcp-remote cached after its browser sign-in and prints only the
# claims that the JWT authorizers check: iss, client_id, aud, scope, token_use and exp. The token
# is read from the file inside Python, so it never appears in the shell history, in a process
# argument or in the output. Decoding does not verify the signature.
#
# Needs python3.
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Usage: scripts/decode-token.sh [tokens.json]

Default: the newest ~/.mcp-auth/mcp-remote-*/*_tokens.json.
EOF
  exit 2
}
[[ $# -le 1 ]] || usage
[[ "${1:-}" != "-h" && "${1:-}" != "--help" ]] || usage

if [[ $# -eq 1 ]]; then
  TOKENS=$1
else
  # shellcheck disable=SC2012 # newest file by modification time; the cache paths have no spaces
  TOKENS=$(ls -t "$HOME"/.mcp-auth/mcp-remote-*/*_tokens.json 2>/dev/null | head -1 || true)
fi
if [[ -z "$TOKENS" || ! -f "$TOKENS" ]]; then
  echo "decode-token: no tokens file found${TOKENS:+: $TOKENS}" >&2
  usage
fi

echo "== $TOKENS"
python3 - "$TOKENS" <<'EOF'
import base64, json, sys

with open(sys.argv[1]) as handle:
    token = json.load(handle)["access_token"]
part = token.split(".")[1]
claims = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
for key in ("iss", "client_id", "aud", "scope", "token_use", "exp"):
    print(f"{key}: {claims.get(key)}")
EOF
