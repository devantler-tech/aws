#!/usr/bin/env bash
# Verify credential storage and role admission without an AWS login.
set -euo pipefail
umask 077
root=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
tool="$root/recovery-operator-session.sh"
[[ $(uname -s) == Linux && $(id -u) != 0 ]]
work=$(mktemp -d /dev/shm/recovery-operator-fixture.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
state="$work/platform-recovery-aws-operator"
role=arn:aws:iam::111122223333:role/rehearsal/approved-role
region=eu-central-1
mkdir "$work/bin"
cat >"$work/bin/aws" <<'AWS_FIXTURE'
#!/bin/bash
set -euo pipefail
mock=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
for name in AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_PROFILE AWS_ENDPOINT_URL HTTP_PROXY; do
  [[ ! -v $name ]]
done
if [[ $* == --version ]]; then
  printf '%s\n' 'aws-cli/2.44.5 fixture'
  exit
fi
[[ "$AWS_SHARED_CREDENTIALS_FILE" == /dev/null && "$AWS_EC2_METADATA_DISABLED" == true &&
  "$AWS_IGNORE_CONFIGURED_ENDPOINT_URLS" == true && "${*:1:6}" == '--profile platform-recovery-operator --region eu-central-1 --no-cli-pager --no-cli-auto-prompt' ]]
for private in "$HOME" "$TMPDIR" "$AWS_LOGIN_CACHE_DIRECTORY"; do
  [[ $(stat -f -c '%T' "$private") == tmpfs && $(stat -c '%a' "$private") == 700 ]]
done
[[ "$AWS_CONFIG_FILE" == "$mock/platform-recovery-aws-operator/config" &&
  "$(stat -c '%a' "$AWS_CONFIG_FILE")" == 600 ]]
printf '%s\n' "${7}" >>"$mock/calls"
case "${*:7}" in
  'login --remote')
    [[ -t 0 && -t 1 && -t 2 ]]
    printf '%s\n' 'synthetic login cache' >"$AWS_LOGIN_CACHE_DIRECTORY/fixture"
    ;;
  '--output json --cli-connect-timeout 8 --cli-read-timeout 20 sts get-caller-identity')
    [[ -f "$AWS_LOGIN_CACHE_DIRECTORY/fixture" ]]
    account=111122223333
    role=approved-role
    if [[ -f "$mock/wrong-account" ]]; then account=111122223334; fi
    if [[ -f "$mock/wrong-role" ]]; then role=other-role; fi
    printf '{"Account":"%s","Arn":"arn:aws:sts::%s:assumed-role/%s/fixture-session"}\n' "$account" "$account" "$role"
    ;;
  logout)
    [[ -f "$AWS_LOGIN_CACHE_DIRECTORY/fixture" ]]
    ;;
  *) exit 2 ;;
esac
AWS_FIXTURE
chmod 700 "$work/bin/aws"
export PATH="$work/bin:$PATH" AWS_ENDPOINT_URL=https://invalid.example AWS_ACCESS_KEY_ID=fixture-ambient

if ! awk 'NR > 1 {exit 1} END {if (NR == 0) exit 1}' /proc/swaps ||
  ! IFS= read -r core_pattern </proc/sys/kernel/core_pattern || [[ "$core_pattern" == '|'* ]]; then
  if result=$(bash "$tool" check "$state" "$region" "$role" 2>&1); then exit 1; fi
  [[ "$result" == 'RECOVERY_AWS_OPERATOR=REFUSED stage=volatile_workspace' && ! -e "$state" ]]
  printf '%s\n' 'Direct operator session refused an unsafe credential workspace.'
  exit
fi

if result=$(bash "$tool" login "$state" "$region" "$role" </dev/null 2>&1); then exit 1; fi
[[ "$result" == 'RECOVERY_AWS_OPERATOR=REFUSED stage=private_terminal' && ! -e "$state" && ! -e "$work/calls" ]]
printf -v login 'bash %q login %q %q %q' "$tool" "$state" "$region" "$role"
touch "$work/wrong-account"
if result=$(script -q -e -f -c "$login" /dev/null | tr -d '\r'); then exit 1; fi
[[ "$result" == 'RECOVERY_AWS_OPERATOR=REFUSED stage=verify_role' && ! -e "$state" ]]
rm -- "$work/wrong-account"

[[ $(script -q -e -f -c "$login" /dev/null | tr -d '\r') == RECOVERY_AWS_OPERATOR=VERIFIED ]]
[[ $(bash "$tool" check "$state" "$region" "$role") == RECOVERY_AWS_OPERATOR=VERIFIED ]]
if result=$(bash "$tool" check "$state" "$region" "${role}-wrong" 2>&1); then exit 1; fi
[[ "$result" == 'RECOVERY_AWS_OPERATOR=REFUSED stage=session_binding' ]]
touch "$work/wrong-role"
if result=$(bash "$tool" check "$state" "$region" "$role" 2>&1); then exit 1; fi
[[ "$result" == 'RECOVERY_AWS_OPERATOR=REFUSED stage=verify_role' && -e "$state" ]]
rm -- "$work/wrong-role"
[[ $(bash "$tool" logout "$state" "$region" "$role") == RECOVERY_AWS_OPERATOR=CLOSED && ! -e "$state" ]]
cmp -s "$work/calls" <(printf '%s\n' login --output login --output --output --output logout)
printf '%s\n' 'Direct AWS operator session verified the exact role, rejected ambient credentials and removed the fixture cache.'
