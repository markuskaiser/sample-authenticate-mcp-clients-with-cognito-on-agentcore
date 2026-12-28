#!/usr/bin/env bash
# Lists or deletes dynamically registered clients (client IDs that start with dcr_) in a Cognito
# user pool. Never prints ClientSecret. Read-only for list; delete requires explicit IDs or
# --all --yes. Refuses any client ID that does not start with dcr_.
#
# Usage:
#   AWS_REGION=<region> scripts/dcr-clients.sh list [<user-pool-id>]
#   AWS_REGION=<region> scripts/dcr-clients.sh delete <id>... [<user-pool-id>]
#   AWS_REGION=<region> scripts/dcr-clients.sh delete --all --yes [<user-pool-id>]
#
# The user pool ID is taken from the last positional argument (not a flag and not a dcr_ ID),
# or from the USER_POOL_ID environment variable. AWS_REGION is required.
#
#   e.g. AWS_REGION=eu-central-1 USER_POOL_ID=eu-central-1_example \
#          scripts/dcr-clients.sh list
#        AWS_REGION=eu-central-1 scripts/dcr-clients.sh delete dcr_abc123 eu-central-1_example
#        AWS_REGION=eu-central-1 USER_POOL_ID=eu-central-1_example \
#          scripts/dcr-clients.sh delete --all --yes
#
# Needs the AWS CLI v2 and jq.
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Usage: AWS_REGION=<region> scripts/dcr-clients.sh list [<user-pool-id>]
       AWS_REGION=<region> scripts/dcr-clients.sh delete <id>... [<user-pool-id>]
       AWS_REGION=<region> scripts/dcr-clients.sh delete --all --yes [<user-pool-id>]

The user pool ID is the last positional argument that is not a flag or dcr_ ID, or USER_POOL_ID.
AWS_REGION is the region of the user pool.
  e.g. AWS_REGION=eu-central-1 USER_POOL_ID=eu-central-1_example \
         scripts/dcr-clients.sh list
       AWS_REGION=eu-central-1 scripts/dcr-clients.sh delete --all --yes eu-central-1_example
EOF
  exit 2
}

[[ $# -ge 1 ]] || usage
[[ "${1:-}" != "-h" && "${1:-}" != "--help" ]] || usage

if [[ -z "${AWS_REGION:-}" ]]; then
  echo "dcr-clients: AWS_REGION is required, e.g. AWS_REGION=eu-central-1" >&2
  usage
fi

SUBCOMMAND=$1
shift

# Separate flags, dcr_ IDs, and other args.  The last non-flag non-dcr_ arg is the pool ID.
# Earlier non-flag non-dcr_ args that look like client IDs are refused.
parse_args() {
  _delete_all=false
  _confirmed=false
  _ids=()
  _other=()
  for arg in "$@"; do
    case "$arg" in
      --all)  _delete_all=true ;;
      --yes)  _confirmed=true ;;
      dcr_*)  _ids+=("$arg") ;;
      -*)     echo "dcr-clients: unknown flag: $arg" >&2; usage ;;
      *)      _other+=("$arg") ;;
    esac
  done
}

# Returns the pool ID from _other (last element) or USER_POOL_ID; refuses earlier _other elements.
resolve_pool() {
  local n=${#_other[@]}
  if [[ $n -gt 0 ]]; then
    # Earlier _other args are refused as non-dcr_ client IDs.
    for ((i = 0; i < n - 1; i++)); do
      echo "dcr-clients: refused: ${_other[$i]} does not start with dcr_" >&2
      exit 1
    done
    echo "${_other[$((n - 1))]}"
  elif [[ -n "${USER_POOL_ID:-}" ]]; then
    echo "$USER_POOL_ID"
  else
    echo "dcr-clients: user pool ID required as argument or USER_POOL_ID" >&2
    usage
  fi
}

# Lists all dcr_ client IDs in the pool (paginates).
list_dcr_ids() {
  local pool_id=$1
  local token=""
  while true; do
    local args=(--region "$AWS_REGION" --user-pool-id "$pool_id" --max-results 60 --output json)
    [[ -n "$token" ]] && args+=(--next-token "$token")
    local page
    page=$(aws cognito-idp list-user-pool-clients "${args[@]}")
    printf '%s\n' "$page" | jq -r '.UserPoolClients[].ClientId | select(startswith("dcr_"))'
    token=$(printf '%s\n' "$page" | jq -r '.NextToken // empty')
    [[ -n "$token" ]] || break
  done
}

case "$SUBCOMMAND" in
  list)
    parse_args "$@"
    pool_id=$(resolve_pool)
    echo "dcr_ clients in $pool_id:"
    ids=$(list_dcr_ids "$pool_id")
    if [[ -z "$ids" ]]; then
      echo "  (none)"
    else
      while IFS= read -r client_id; do
        info=$(aws cognito-idp describe-user-pool-client \
          --region "$AWS_REGION" \
          --user-pool-id "$pool_id" \
          --client-id "$client_id" \
          --output json)
        # Never print ClientSecret.
        printf '%s\n' "$info" | jq -r '.UserPoolClient |
          "  client_id:     " + .ClientId,
          "  client_name:   " + (.ClientName // "<unset>"),
          "  callback_urls: " + ((.CallbackURLs // []) | join(", ")),
          ""'
      done <<<"$ids"
    fi
    ;;

  delete)
    parse_args "$@"
    pool_id=$(resolve_pool)

    if $_delete_all; then
      if ! $_confirmed; then
        echo "dcr-clients: --all requires --yes to confirm deletion of all dcr_ clients" >&2
        exit 2
      fi
      if [[ ${#_ids[@]} -gt 0 ]]; then
        echo "dcr-clients: cannot combine --all with explicit client IDs" >&2
        exit 2
      fi
      # A while-read loop instead of mapfile: macOS ships bash 3.2.
      while IFS= read -r _id; do
        [[ -n "$_id" ]] && _ids+=("$_id")
      done < <(list_dcr_ids "$pool_id")
      if [[ ${#_ids[@]} -eq 0 ]]; then
        echo "No dcr_ clients found in $pool_id."
        exit 0
      fi
    else
      if [[ ${#_ids[@]} -eq 0 ]]; then
        echo "dcr-clients: no dcr_ client IDs given" >&2
        usage
      fi
    fi

    deleted=0
    failed=0
    for id in "${_ids[@]}"; do
      echo "deleting $id …"
      if aws cognito-idp delete-user-pool-client \
          --region "$AWS_REGION" \
          --user-pool-id "$pool_id" \
          --client-id "$id" 2>&1; then
        deleted=$((deleted + 1))
      else
        echo "dcr-clients: failed to delete $id" >&2
        failed=$((failed + 1))
      fi
    done
    echo "deleted: $deleted  failed: $failed"
    [[ $failed -eq 0 ]]
    ;;

  *)
    echo "dcr-clients: unknown subcommand: $SUBCOMMAND (use list or delete)" >&2
    usage
    ;;
esac
