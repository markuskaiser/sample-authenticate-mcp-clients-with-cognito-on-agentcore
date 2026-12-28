#!/usr/bin/env bash
# Lists or deletes consent records from the consent gate's DynamoDB table.
# Never prints tokens, secrets or pending sign-in items.
# Read-only for list; revoke requires --user or (--all-users --client) and confirmation unless --yes.
#
# Usage:
#   AWS_REGION=<region> CONSENT_TABLE=<table> scripts/consents.sh list \
#     [--user <email|sub>] [--client <client-id>] [<user-pool-id>]
#   AWS_REGION=<region> CONSENT_TABLE=<table> scripts/consents.sh revoke \
#     --user <email|sub> [--client <client-id>] [--scope <scope>] [--yes] [<user-pool-id>]
#   AWS_REGION=<region> CONSENT_TABLE=<table> scripts/consents.sh revoke \
#     --all-users --client <client-id> [--scope <scope>] [--yes] [<user-pool-id>]
#
# CONSENT_TABLE is the ConsentTableName output of the Identity stack.
# USER_POOL_ID or the last positional argument is the UserPoolId output of the Identity stack;
#   required only when --user <email> is given (email-to-sub lookup via Cognito).
# AWS_REGION is the region of the user pool and the DynamoDB table.
#
#   e.g. AWS_REGION=eu-central-1 CONSENT_TABLE=agentcore-auth-ConsentTable-example \
#          USER_POOL_ID=eu-central-1_example scripts/consents.sh list
#        AWS_REGION=eu-central-1 CONSENT_TABLE=agentcore-auth-ConsentTable-example \
#          scripts/consents.sh revoke --user sub-example-123 --client dcr_abc --yes
#        AWS_REGION=eu-central-1 CONSENT_TABLE=agentcore-auth-ConsentTable-example \
#          scripts/consents.sh revoke --all-users --client https://example.com/client.json --yes
#
# Needs the AWS CLI v2 and jq.
# Compatible with bash 3.2 (macOS default); no bash 4+ features.
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Usage:
  AWS_REGION=<region> CONSENT_TABLE=<table> scripts/consents.sh list \
    [--user <email|sub>] [--client <client-id>] [<user-pool-id>]
  AWS_REGION=<region> CONSENT_TABLE=<table> scripts/consents.sh revoke \
    --user <email|sub> [--client <client-id>] [--scope <scope>] [--yes] [<user-pool-id>]
  AWS_REGION=<region> CONSENT_TABLE=<table> scripts/consents.sh revoke \
    --all-users --client <client-id> [--scope <scope>] [--yes] [<user-pool-id>]

CONSENT_TABLE  the ConsentTableName output of the Identity stack.
USER_POOL_ID   the UserPoolId output of the Identity stack; required when --user is an e-mail.
AWS_REGION     region of the user pool and the DynamoDB table.
EOF
  exit 2
}

[[ $# -ge 1 ]] || usage
[[ "${1:-}" != "-h" && "${1:-}" != "--help" ]] || usage

if [[ -z "${AWS_REGION:-}" ]]; then
  echo "consents: AWS_REGION is required, e.g. AWS_REGION=eu-central-1" >&2
  usage
fi
if [[ -z "${CONSENT_TABLE:-}" ]]; then
  echo "consents: CONSENT_TABLE is required (the ConsentTableName output of the Identity stack)" >&2
  usage
fi

SUBCOMMAND=$1
shift

# Parse flags and collect the leftover positional arg (pool ID).
parse_args() {
  _user=""
  _client=""
  _scope=""
  _all_users=false
  _confirmed=false
  _other=()
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --user)
        [[ $# -ge 2 ]] || { echo "consents: --user requires a value" >&2; usage; }
        _user=$2; shift 2 ;;
      --client)
        [[ $# -ge 2 ]] || { echo "consents: --client requires a value" >&2; usage; }
        _client=$2; shift 2 ;;
      --scope)
        [[ $# -ge 2 ]] || { echo "consents: --scope requires a value" >&2; usage; }
        _scope=$2; shift 2 ;;
      --all-users) _all_users=true; shift ;;
      --yes)       _confirmed=true; shift ;;
      -*) echo "consents: unknown flag: $1" >&2; usage ;;
      *)  _other+=("$1"); shift ;;
    esac
  done
}

# Returns the pool ID from _other (last element) or USER_POOL_ID; refuses earlier _other elements.
resolve_pool() {
  local n=${#_other[@]}
  if [[ $n -gt 0 ]]; then
    for ((i = 0; i < n - 1; i++)); do
      echo "consents: unexpected positional argument: ${_other[$i]}" >&2
      exit 1
    done
    echo "${_other[$((n - 1))]}"
  elif [[ -n "${USER_POOL_ID:-}" ]]; then
    echo "$USER_POOL_ID"
  else
    echo ""
  fi
}

# Resolves an e-mail address to a Cognito sub; prints the sub or exits with error.
# Returns the value unchanged when it doesn't contain '@' (treat as sub).
# Looks up the 'sub' attribute (not Username, which may differ in some pool configurations).
email_to_sub() {
  local input=$1
  local pool_id=$2
  if [[ "$input" != *@* ]]; then
    echo "$input"
    return
  fi
  if [[ -z "$pool_id" ]]; then
    echo "consents: --user with an e-mail address requires USER_POOL_ID or a positional pool-id argument" >&2
    exit 2
  fi
  local result
  result=$(aws cognito-idp list-users \
    --region "$AWS_REGION" \
    --user-pool-id "$pool_id" \
    --filter "email = \"$input\"" \
    --output json) || {
    echo "consents: failed to look up Cognito users for e-mail: $input" >&2
    exit 1
  }
  local count
  count=$(printf '%s\n' "$result" | jq '.Users | length') || {
    echo "consents: failed to parse Cognito list-users response" >&2
    exit 1
  }
  if [[ "$count" -eq 0 ]]; then
    echo "consents: no Cognito user found for e-mail: $input" >&2
    exit 1
  fi
  if [[ "$count" -gt 1 ]]; then
    echo "consents: $count users found for e-mail: $input (expected 1)" >&2
    exit 1
  fi
  local sub_val
  sub_val=$(printf '%s\n' "$result" | jq -r \
    '.Users[0].Attributes[] | select(.Name == "sub") | .Value') || {
    echo "consents: failed to extract sub attribute from Cognito response" >&2
    exit 1
  }
  if [[ -z "$sub_val" ]]; then
    echo "consents: Cognito user matched but has no sub attribute for e-mail: $input" >&2
    exit 1
  fi
  echo "$sub_val"
}

# Format epoch seconds as ISO 8601 UTC, or "never" if empty.
# GNU date first (Linux), then BSD date (macOS).
epoch_to_iso() {
  local epoch=$1
  if [[ -z "$epoch" || "$epoch" == "null" ]]; then
    echo "never"
    return
  fi
  date -u -d "@$epoch" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null \
    || date -u -r "$epoch" +%Y-%m-%dT%H:%M:%SZ
}

# Print one consent record as a row.
# Args: sub email(or "") client_name client_id scope redirect_host granted_epoch expires_epoch now_epoch
print_row() {
  local sub=$1 email=$2 client_name=$3 client_id=$4 scope=$5
  local redirect_host=$6 granted_epoch=$7 expires_epoch=$8 now_epoch=$9
  local user_col
  if [[ -n "$email" ]]; then
    user_col="$sub ($email)"
  else
    user_col="$sub"
  fi
  local expires_str
  expires_str=$(epoch_to_iso "$expires_epoch")
  local granted_str
  granted_str=$(epoch_to_iso "$granted_epoch")
  local expired_tag=""
  if [[ -n "$expires_epoch" && "$expires_epoch" != "null" && "$expires_epoch" -lt "$now_epoch" ]]; then
    expired_tag=" [EXPIRED]"
  fi
  printf '  user:          %s\n'   "$user_col"
  printf '  client_name:   %s\n'   "${client_name:-<unset>}"
  printf '  client_id:     %s\n'   "$client_id"
  printf '  scope:         %s\n'   "$scope"
  printf '  redirect_host: %s\n'   "$redirect_host"
  printf '  granted:       %s\n'   "$granted_str"
  printf '  expires:       %s%s\n' "$expires_str" "$expired_tag"
  printf '\n'
}

NOW=$(date +%s)

# Query consent records for a single sub (pk = sub, optionally sk begins_with client prefix).
# Prints one JSON item per line. Returns non-zero if any aws or jq call fails.
query_sub() {
  local sub=$1
  local client_prefix=$2
  local token="" key_cond expr_vals page last_key
  if [[ -n "$client_prefix" ]]; then
    key_cond='pk = :sub AND begins_with(sk, :prefix)'
    expr_vals=$(jq -n --arg sub "$sub" --arg prefix "$client_prefix " \
      '{":sub": {"S": $sub}, ":prefix": {"S": $prefix}}') || return 1
  else
    key_cond='pk = :sub'
    expr_vals=$(jq -n --arg sub "$sub" '{":sub": {"S": $sub}}') || return 1
  fi
  while true; do
    local args=(
      --region "$AWS_REGION"
      --table-name "$CONSENT_TABLE"
      --key-condition-expression "$key_cond"
      --expression-attribute-values "$expr_vals"
      --output json
    )
    [[ -n "$token" ]] && args+=(--exclusive-start-key "$token")
    page=$(aws dynamodb query "${args[@]}") || return 1
    # jq exits 5 (no valid result) on an empty array; suppress it with || : so callers
    # see exit 0 for empty results. Actual parse errors go to stderr and are non-zero too,
    # but those are indistinguishable from exit 5 here — the aws check above is the gate.
    printf '%s\n' "$page" | jq -c '.Items[]' || :
    last_key=$(printf '%s\n' "$page" | jq -r '.LastEvaluatedKey // ""') || return 1
    [[ -n "$last_key" ]] || break
    token=$last_key
  done
}

# Scan all consent records (skips pending# items via filter expression).
# Prints one JSON item per line. Returns non-zero if any aws or jq call fails.
scan_all() {
  local token="" filter_expr expr_vals page last_key
  filter_expr='NOT begins_with(pk, :pending)'
  expr_vals=$(jq -n '{":pending": {"S": "pending#"}}') || return 1
  while true; do
    local args=(
      --region "$AWS_REGION"
      --table-name "$CONSENT_TABLE"
      --filter-expression "$filter_expr"
      --expression-attribute-values "$expr_vals"
      --output json
    )
    [[ -n "$token" ]] && args+=(--exclusive-start-key "$token")
    page=$(aws dynamodb scan "${args[@]}") || return 1
    # Same as query_sub: suppress jq exit 5 on empty arrays with || :
    printf '%s\n' "$page" | jq -c '.Items[]' || :
    last_key=$(printf '%s\n' "$page" | jq -r '.LastEvaluatedKey // ""') || return 1
    [[ -n "$last_key" ]] || break
    token=$last_key
  done
}

# Given a JSON item line from DynamoDB output, print it as a consent row.
# email_arg is the resolved e-mail (may be empty when listing without --user).
print_item() {
  local item=$1
  local email_arg=$2
  local sub
  sub=$(printf '%s\n' "$item" | jq -r '.pk.S')
  # Skip pending sign-ins (should not appear from query, but guard for scan).
  if [[ "$sub" == pending#* ]]; then
    return
  fi
  local sk
  sk=$(printf '%s\n' "$item" | jq -r '.sk.S')
  # sk = '<clientId> <scope>' — split on the first space.
  local client_id="${sk%% *}"
  local scope="${sk#* }"
  local client_name redirect_host granted_epoch expires_epoch
  client_name=$(printf '%s\n' "$item" | jq -r '.clientName.S // ""')
  redirect_host=$(printf '%s\n' "$item" | jq -r '.redirectHost.S // ""')
  granted_epoch=$(printf '%s\n' "$item" | jq -r '.grantedAt.N // ""')
  expires_epoch=$(printf '%s\n' "$item" | jq -r '.expiresAt.N // ""')
  print_row "$sub" "$email_arg" "$client_name" "$client_id" "$scope" \
    "$redirect_host" "$granted_epoch" "$expires_epoch" "$NOW"
}

# ── list subcommand ──────────────────────────────────────────────────────────

case "$SUBCOMMAND" in
  list)
    parse_args "$@"
    pool_id=$(resolve_pool)

    email_arg=""
    if [[ -n "$_user" ]]; then
      sub=$(email_to_sub "$_user" "$pool_id")
      if [[ "$_user" == *@* ]]; then
        email_arg="$_user"
      fi
      # Collect all items first so a failed AWS call propagates as a non-zero exit.
      items=$(query_sub "$sub" "${_client:-}") || exit 1
      count=0
      while IFS= read -r item; do
        [[ -n "$item" ]] || continue
        # Apply --client and --scope filters (server-side prefix covers --client for query).
        if [[ -n "$_client" ]]; then
          sk=$(printf '%s\n' "$item" | jq -r '.sk.S')
          item_client="${sk%% *}"
          [[ "$item_client" == "$_client" ]] || continue
        fi
        if [[ -n "$_scope" ]]; then
          sk=$(printf '%s\n' "$item" | jq -r '.sk.S')
          item_scope="${sk#* }"
          [[ "$item_scope" == "$_scope" ]] || continue
        fi
        print_item "$item" "$email_arg"
        count=$((count + 1))
      done <<< "$items"
    else
      # Scan: collect all items first, then apply optional --client and --scope filters.
      items=$(scan_all) || exit 1
      count=0
      while IFS= read -r item; do
        [[ -n "$item" ]] || continue
        if [[ -n "$_client" ]]; then
          sk=$(printf '%s\n' "$item" | jq -r '.sk.S')
          item_client="${sk%% *}"
          [[ "$item_client" == "$_client" ]] || continue
        fi
        if [[ -n "$_scope" ]]; then
          sk=$(printf '%s\n' "$item" | jq -r '.sk.S')
          item_scope="${sk#* }"
          [[ "$item_scope" == "$_scope" ]] || continue
        fi
        print_item "$item" ""
        count=$((count + 1))
      done <<< "$items"
    fi

    if [[ $count -eq 0 ]]; then
      echo "(no matching consent records)"
    fi
    ;;

# ── revoke subcommand ────────────────────────────────────────────────────────

  revoke)
    parse_args "$@"
    pool_id=$(resolve_pool)

    # Guard: without --user, --all-users --client is required.
    if [[ -z "$_user" ]] && ! $_all_users; then
      echo "consents: revoke requires --user <email|sub> or --all-users --client <client-id>" >&2
      usage
    fi
    if $_all_users && [[ -n "$_user" ]]; then
      echo "consents: cannot combine --all-users with --user" >&2
      exit 2
    fi
    if $_all_users && [[ -z "$_client" ]]; then
      echo "consents: --all-users requires --client <client-id>" >&2
      usage
    fi

    # Collect matching records.
    declare -a keys=()
    declare -a summaries=()

    collect_item() {
      local item=$1
      [[ -n "$item" ]] || return 0
      local sub
      sub=$(printf '%s\n' "$item" | jq -r '.pk.S')
      [[ "$sub" == pending#* ]] && return
      local sk
      sk=$(printf '%s\n' "$item" | jq -r '.sk.S')
      local item_client="${sk%% *}"
      local item_scope="${sk#* }"
      if [[ -n "$_client" && "$item_client" != "$_client" ]]; then return; fi
      if [[ -n "$_scope"  && "$item_scope"  != "$_scope"  ]]; then return; fi
      keys+=("$sub	$sk")
      summaries+=("  sub=$sub  sk=\"$sk\"")
    }

    if [[ -n "$_user" ]]; then
      sub=$(email_to_sub "$_user" "$pool_id")
      items=$(query_sub "$sub" "${_client:-}") || exit 1
      while IFS= read -r item; do
        collect_item "$item"
      done <<< "$items"
    else
      # --all-users --client
      items=$(scan_all) || exit 1
      while IFS= read -r item; do
        collect_item "$item"
      done <<< "$items"
    fi

    if [[ ${#keys[@]} -eq 0 ]]; then
      echo "consents: no matching consent records found."
      exit 0
    fi

    echo "Matching consent records (${#keys[@]}):"
    for s in "${summaries[@]}"; do
      echo "$s"
    done
    echo ""

    if ! $_confirmed; then
      printf 'Delete these %d record(s)? [y/N] ' "${#keys[@]}"
      read -r answer || answer=""
      case "$answer" in
        [yY]|[yY][eE][sS]) ;;
        *) echo "Aborted."; exit 0 ;;
      esac
    fi

    deleted=0
    failed=0
    for key in "${keys[@]}"; do
      local_sub="${key%%	*}"
      local_sk="${key##*	}"
      local_client="${local_sk%% *}"
      local_scope="${local_sk#* }"
      echo "deleting sub=$local_sub  client=$local_client  scope=$local_scope …"
      key_json=$(jq -n --arg pk "$local_sub" --arg sk "$local_sk" \
        '{"pk":{"S":$pk},"sk":{"S":$sk}}') || {
        echo "consents: failed to build key JSON for sub=$local_sub" >&2
        failed=$((failed + 1))
        continue
      }
      if aws dynamodb delete-item \
          --region "$AWS_REGION" \
          --table-name "$CONSENT_TABLE" \
          --key "$key_json" 2>&1; then
        deleted=$((deleted + 1))
      else
        echo "consents: failed to delete sub=$local_sub sk=\"$local_sk\"" >&2
        failed=$((failed + 1))
      fi
    done
    echo "deleted: $deleted  failed: $failed"
    if [[ $deleted -gt 0 ]]; then
      echo ""
      echo "Note: the client keeps its current access token until it expires (60 minutes in this"
      echo "sample). The trigger will refuse its next token refresh, and the user will see the"
      echo "consent page again on the next sign-in."
    fi
    [[ $failed -eq 0 ]]
    ;;

  *)
    echo "consents: unknown subcommand: $SUBCOMMAND (use list or revoke)" >&2
    usage
    ;;
esac
