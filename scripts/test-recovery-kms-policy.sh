#!/usr/bin/env bash
set -euo pipefail

root=$(CDPATH='' cd -- "${BASH_SOURCE[0]%/*}/.." && pwd -P)
renderer="$root/scripts/render-recovery-kms-policy.jq"
example="$root/docs/recovery/kms-policy-input.example.json"

jq -e -f "$renderer" "$example" | jq -e --slurpfile sample "$example" '
  $sample[0] as $input |
  ([.key_policy.Statement[] | select(.Sid == "SeparateKeyManagementFromCryptography") | .Principal.AWS[]] | sort)
    == ([$input.custodian,$input.rotation_admin,$input.runner,$input.trigger] | sort)
  and (.recovery_role_runner_trust_statement | .Action == "sts:AssumeRole" and
       .Condition.ArnEquals["aws:PrincipalArn"] == $input.runner and
       .Principal.AWS == "arn:aws:iam::111122223333:root")
  and (.runner_identity_policy.Statement |
       length == 1 and .[0].Action == "sts:AssumeRole" and .[0].Resource == $input.recoverer)
  and ([.packager_identity_policy.Statement[].Action[]] == ["kms:Encrypt"])
  and ([.recovery_identity_policy.Statement[].Action[]] == ["kms:Decrypt"])
' >/dev/null

jq 'del(.runner,.trigger)' "$example" | jq -e -f "$renderer" |
  jq -e 'keys == ["key_policy","packager_identity_policy","recovery_identity_policy"]' >/dev/null

for invalid in '.trigger=.runner' '.runner=.recoverer' 'del(.runner)'; do
  if jq "$invalid" "$example" | jq -e -f "$renderer" >/dev/null 2>&1; then
    printf '%s\n' 'Unsafe recovery role policy input was accepted.' >&2
    exit 1
  fi
done

printf '%s\n' 'Recovery role policy checks passed.'
