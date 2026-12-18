#!/usr/bin/env bash
# Render a reviewable EC2 request or verify saved readbacks. No AWS calls.
set -euo pipefail
export LC_ALL=C
refuse() {
  printf '%s\n' RECOVERY_RUNNER_HOST=REFUSED >&2
  exit 1
}
case "$#:${1:-}" in
  2:render | 2:bootstrap-policy | 3:session-policy | 3:switch-profile | 3:verify) ;;
  *) refuse ;;
esac
root=$(CDPATH='' cd -- "${BASH_SOURCE[0]%/*}" && pwd -P)
plan=$(jq -cejS -s 'select(length==1)|.[0]' "$2" 2>/dev/null) || refuse
token=$(printf '%s' "$plan" | sha256sum) || refuse
readback=${3:-/dev/null}
jq -necS --arg mode "$1" --arg token "${token%% *}" --argjson plan "$plan" \
  --slurpfile readback "$readback" -f "$root/recovery-runner-host.jq" 2>/dev/null || refuse
