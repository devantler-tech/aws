#!/usr/bin/env bash
# Open or check an existing AWS console role for the direct recovery operator.
set +x
set -euo pipefail
umask 077
export LC_ALL=C

stage=inputs
refuse() {
  printf 'RECOVERY_AWS_OPERATOR=REFUSED stage=%s\n' "$stage" >&2
  exit 1
}
trap refuse ERR
[[ $# == 4 && $(uname -s) == Linux && $(id -u) != 0 ]] || refuse
operation=$1 state=$2 region=$3 role=$4
case "$operation" in login | check | logout) ;; *) refuse ;; esac
[[ "$state" == /*/platform-recovery-aws-operator && "$state" != *'/../'* && "$state" != *'/./'* ]] || refuse
[[ "$region" =~ ^[a-z]{2}-[a-z0-9-]+-[0-9]+$ ]]
[[ "$role" =~ ^arn:aws:iam::([0-9]{12}):role/([A-Za-z0-9_+=,.@/-]+)$ ]]
account=${BASH_REMATCH[1]}
assumed_prefix="arn:aws:sts::$account:assumed-role/${role##*/}/"
profile=platform-recovery-operator
aws=$(type -P aws) || refuse
[[ "$aws" == /* && -x "$aws" ]] || refuse

stage=volatile_workspace
parent=$(dirname -- "$state")
[[ -d "$parent" && ! -L "$parent" && $(cd -- "$parent" && pwd -P) == "$parent" &&
$(stat -f -c '%T' "$parent") == tmpfs ]] || refuse
awk 'NR > 1 {exit 1} END {if (NR == 0) exit 1}' /proc/swaps || refuse
IFS= read -r core_pattern </proc/sys/kernel/core_pattern || refuse
[[ "$core_pattern" != '|'* ]] || refuse
ulimit -c 0 || refuse

stage=toolchain
cli_version=$(env -i PATH=/usr/bin:/bin LC_ALL=C "$aws" --version 2>/dev/null) || refuse
[[ "$cli_version" =~ ^aws-cli/2\.([0-9]{1,3})\.[0-9]{1,3}[[:space:]] ]] || refuse
((10#${BASH_REMATCH[1]} >= 32)) || refuse

config="$state/config"
ready="$state/verified-role"
session_home="$state/home"
cache="$state/login-cache"
session_temp="$state/tmp"
clean=(env -i PATH=/usr/bin:/bin LC_ALL=C "HOME=$session_home" "TMPDIR=$session_temp"
  "AWS_CONFIG_FILE=$config" "AWS_LOGIN_CACHE_DIRECTORY=$cache" AWS_SHARED_CREDENTIALS_FILE=/dev/null
  AWS_EC2_METADATA_DISABLED=true AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true AWS_STS_REGIONAL_ENDPOINTS=regional
  AWS_CLI_AUTO_PROMPT=off AWS_MAX_ATTEMPTS=1)
cli=("${clean[@]}" "$aws" --profile "$profile" --region "$region" --no-cli-pager --no-cli-auto-prompt)

private() {
  [[ -d "$1" && ! -L "$1" && -O "$1" && $(stat -c '%a' "$1") == 700 &&
  $(stat -f -c '%T' "$1") == tmpfs ]]
}
verify_role() {
  "${cli[@]}" --output json --cli-connect-timeout 8 --cli-read-timeout 20 sts get-caller-identity </dev/null 2>/dev/null |
    jq -e --arg account "$account" --arg prefix "$assumed_prefix" '
      .Account==$account and (.Arn|type=="string" and startswith($prefix) and
        (ltrimstr($prefix)|test("^[A-Za-z0-9_+=,.@-]{2,64}$")))
    ' >/dev/null
}
scope() { printf '%s\n' "$role" "$region"; }

if [[ "$operation" == login ]]; then
  stage=private_terminal
  [[ -t 0 && -t 1 && -t 2 ]] || refuse
  stage=create_session
  mkdir -m 700 -- "$state" || refuse
  trap 'rm -rf -- "$state"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  trap 'exit 129' HUP
  mkdir -m 700 -- "$session_home" "$cache" "$session_temp"
  printf '[profile %s]\nregion = %s\ncli_history = disabled\n' "$profile" "$region" >"$config"
  stage=console_sign_in
  "${cli[@]}" login --remote || refuse
  stage=verify_role
  verify_role || refuse
  scope >"$ready"
  trap - EXIT INT TERM HUP
else
  stage=session_binding
  if ! private "$state" || ! private "$session_home" || ! private "$cache" || ! private "$session_temp"; then
    refuse
  fi
  [[ -f "$config" && ! -L "$config" && -O "$config" && $(stat -c '%a' "$config") == 600 &&
  -f "$ready" && ! -L "$ready" && -O "$ready" && $(stat -c '%a' "$ready") == 600 ]] || refuse
  cmp -s -- "$ready" <(scope) || refuse
  if [[ "$operation" == logout ]]; then
    stage=logout
    trap 'rm -rf -- "$state"' EXIT
    "${cli[@]}" logout </dev/null >/dev/null 2>&1 || refuse
    printf '%s\n' RECOVERY_AWS_OPERATOR=CLOSED
    exit
  fi
  stage=verify_role
  verify_role || refuse
fi
printf '%s\n' RECOVERY_AWS_OPERATOR=VERIFIED
