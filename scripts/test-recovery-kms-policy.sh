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
  and (.administrator_guard_identity_policy == {
    Version:"2012-10-17",Statement:[
      {Sid:"DenyKeyUseAndAvailabilityChanges",Effect:"Deny",Resource:$input.key_arn,Action:[
        "kms:Encrypt","kms:Decrypt","kms:ReEncrypt*","kms:GenerateDataKey*",
        "kms:DisableKey","kms:ScheduleKeyDeletion","kms:CreateGrant","kms:ReplicateKey","kms:UpdatePrimaryRegion"]},
      {Sid:"DenyAssumingRecoveryKeyUserRoles",Effect:"Deny",Action:"sts:AssumeRole",
       Resource:[$input.packager,$input.recoverer]}
    ]})
' >/dev/null

jq 'del(.runner,.trigger)' "$example" | jq -e -f "$renderer" |
  jq -e 'keys == ["administrator_guard_identity_policy","key_policy","packager_identity_policy","recovery_identity_policy"]' >/dev/null

for invalid in '.trigger=.runner' '.runner=.recoverer' 'del(.runner)'; do
  if jq "$invalid" "$example" | jq -e -f "$renderer" >/dev/null 2>&1; then
    printf '%s\n' 'Unsafe recovery role policy input was accepted.' >&2
    exit 1
  fi
done

with_archive() {
  jq '.archive={bucket:"fixture-recovery-archive",bucket_owner:"111122223333",
    reader:"arn:aws:iam::111122223333:role/fixture-archive-reader",retention_days:90}' "$example"
}
with_archive | jq -e -f "$renderer" | jq -e --slurpfile sample <(with_archive) '
  $sample[0] as $input |
  ("arn:aws:s3:::"+$input.archive.bucket) as $bucket |
  ["sts:AssumeRole","sts:SetSourceIdentity"] as $actions |
  {StringLike:{"sts:SourceIdentity":("?"*64)}} as $constraint |
  ([.archive_reader_identity_policy.Statement[].Action] == ["s3:GetObjectVersion"]) and
  (.archive_reader_identity_policy.Statement[0].Resource ==
    ("arn:aws:s3:::"+$input.archive.bucket+"/generations/${aws:SourceIdentity}/*")) and
  .archive_reader_identity_policy.Statement[0].Condition.StringEquals["s3:ResourceAccount"] == $input.archive.bucket_owner and
  .archive_bucket_policy_statement==(.archive_reader_identity_policy.Statement[0]+{Principal:{AWS:$input.archive.reader}}) and
  .archive_bucket_policy=={Version:"2012-10-17",Statement:[
    {Sid:"RequireArchiveTls",Effect:"Deny",Principal:"*",Action:"s3:*",
      Resource:[$bucket,$bucket+"/*"],Condition:{Bool:{"aws:SecureTransport":"false"}}},
    .archive_bucket_policy_statement
  ]} and
  .archive_location.bucket_owner == $input.archive.bucket_owner and
  .archive_location.reader_role_arn == $input.archive.reader and
  (.archive_location | has("generation_sha256") | not) and
  .archive_reader_trust_statement.Action==$actions and
  .archive_reader_trust_statement.Condition==($constraint+{ArnEquals:{"aws:PrincipalArn":$input.runner}}) and
  .runner_identity_policy.Statement==[
    {Sid:"AssumeOnlyTheRecoveryRole",Effect:"Allow",Action:"sts:AssumeRole",Resource:$input.recoverer},
    {Sid:"AssumeReadOnlyArchiveRole",Effect:"Allow",Action:$actions,Resource:$input.archive.reader,Condition:$constraint}
  ] and
  any(.key_policy.Statement[]; .Sid=="SeparateKeyManagementFromCryptography" and
    .Effect=="Deny" and (.Principal.AWS|index($input.archive.reader)!=null)) and
  .archive_object_lock_configuration.Rule.DefaultRetention == {Mode:"COMPLIANCE",Days:90}
' >/dev/null
for invalid in '.archive.reader=.recoverer' '.archive.reader=.trigger' '.archive.reader=.runner' \
  '.archive.generation_sha256=("a"*64)' '.archive.bucket="fixture/*"' '.archive.retention_days=0' 'del(.runner,.trigger)'; do
  if with_archive | jq "$invalid" | jq -e -f "$renderer" >/dev/null 2>&1; then
    printf '%s\n' 'Unsafe archive role policy input was accepted.' >&2
    exit 1
  fi
done

with_publisher() {
  with_archive | jq '.archive.publication={
    host_role:"arn:aws:iam::111122223333:role/fixture-publisher-host",
    publisher:"arn:aws:iam::111122223333:role/fixture-archive-publisher"}'
}
with_publisher | jq -e -f "$renderer" | jq -e --slurpfile sample <(with_publisher) '
  $sample[0] as $input |
  $input.archive.publication as $publisher |
  ("arn:aws:s3:::"+$input.archive.bucket) as $bucket |
  "generations/${aws:SourceIdentity}/*" as $prefix |
  ["sts:AssumeRole","sts:SetSourceIdentity"] as $actions |
  {StringLike:{"sts:SourceIdentity":("?"*64)}} as $constraint |
  .archive_location.publisher_role_arn==$publisher.publisher and
  .archive_bucket_policy.Statement[1:]==([.archive_bucket_policy_statement]+.archive_publisher_bucket_policy_statements) and
  .archive_publisher_trust_statement.Action==$actions and
  .archive_publisher_trust_statement.Condition==($constraint+{ArnEquals:{"aws:PrincipalArn":$publisher.host_role}}) and
  .archive_publisher_host_identity_policy.Statement==[
    {Sid:"AssumeOnlyTheArchivePublisherRole",Effect:"Allow",Action:$actions,Resource:$publisher.publisher,Condition:$constraint}
  ] and
  all(.runner_identity_policy.Statement[]; .Resource!=$publisher.publisher) and
  any(.key_policy.Statement[]; .Sid=="SeparateKeyManagementFromCryptography" and .Effect=="Deny" and
    (.Principal.AWS|index($publisher.publisher)!=null and index($publisher.host_role)!=null)) and
  (.archive_publisher_identity_policy.Statement as $grants |
    ([ $grants[] | select(.Effect=="Allow") | .Action | if type=="array" then .[] else . end ] | sort) ==
      ["s3:AbortMultipartUpload","s3:GetBucketObjectLockConfiguration","s3:GetObjectRetention","s3:GetObjectVersion",
       "s3:ListBucketVersions","s3:PutObject"] and
    any($grants[]; .Action=="s3:ListBucketVersions" and .Resource==$bucket and .Condition.StringLike["s3:prefix"]==$prefix) and
    all($grants[] | select(.Effect=="Allow"); .Condition.StringEquals["s3:ResourceAccount"]==$input.archive.bucket_owner) and
    all($grants[] | select(.Resource!=$bucket); .Resource==($bucket+"/"+$prefix)) and
    any($grants[]; .Effect=="Deny" and .Action=="s3:PutObject" and
      .Condition=={StringNotEquals:{"s3:if-none-match":"*"},Bool:{"s3:ObjectCreationOperation":"true"}}) and
    .archive_publisher_bucket_policy_statements==($grants|map(.+{Principal:{AWS:$publisher.publisher}}))) and
  .archive_incomplete_upload_lifecycle_rule=={
    ID:"AbortIncompleteRecoveryArchiveUploads",Status:"Enabled",Filter:{Prefix:"generations/"},
    AbortIncompleteMultipartUpload:{DaysAfterInitiation:1}}
' >/dev/null
for invalid in '.archive.publication.publisher=.archive.reader' '.archive.publication.publisher=.recoverer' \
  '.archive.publication.host_role=.runner' '.archive.publication.host_role=.archive.publication.publisher' \
  'del(.archive.publication.host_role)'; do
  if with_publisher | jq "$invalid" | jq -e -f "$renderer" >/dev/null 2>&1; then
    printf '%s\n' 'Unsafe archive publication policy input was accepted.' >&2
    exit 1
  fi
done

with_storage() {
  with_publisher | jq '.archive.storage={
    key_arn:"arn:aws:kms:eu-central-1:111122223333:key/22345678-1234-1234-1234-123456789012",
    log_bucket:"fixture-recovery-access-logs"}'
}
with_storage | jq -e -f "$renderer" | jq -e --slurpfile sample <(with_storage) '
  $sample[0].archive as $archive |
  $archive.storage.key_arn as $key |
  ("arn:aws:s3:::"+$archive.bucket) as $bucket |
  "s3:x-amz-server-side-encryption" as $algorithm |
  "s3:x-amz-server-side-encryption-aws-kms-key-id" as $key_header |
  {StringEquals:{"kms:ViaService":"s3.eu-central-1.amazonaws.com"},
    StringLike:{"kms:EncryptionContext:aws:s3:arn":($bucket+"/generations/*")}} as $scope |
  {Sid:"ReadArchiveObjectsViaS3",Effect:"Allow",Action:["kms:Decrypt"],Resource:$key,Condition:$scope} as $read |
  ($read+{Sid:"PublishArchiveObjectsViaS3",Action:["kms:Decrypt","kms:GenerateDataKey"]}) as $publish |
  .archive_reader_identity_policy.Statement[-1]==$read and
  .archive_publisher_identity_policy.Statement[-1]==$publish and
  .archive_storage_key_policy_statements==[
    ($read+{Resource:"*",Principal:{AWS:$archive.reader}}),
    ($publish+{Resource:"*",Principal:{AWS:$archive.publication.publisher}})] and
  .archive_bucket_policy.Statement[-4:]==([
    {Sid:"DenyArchiveEncryptionOverride",Condition:{Null:{($algorithm):"false"},StringNotEquals:{($algorithm):"aws:kms"}}},
    {Sid:"DenyArchiveKmsWithoutApprovedKey",Condition:{StringEquals:{($algorithm):"aws:kms"},Null:{($key_header):"true"}}},
    {Sid:"DenyDifferentArchiveKmsKey",Condition:{Null:{($key_header):"false"},StringNotEquals:{($key_header):$key}}},
    {Sid:"DenyArchiveCustomerProvidedKey",Condition:{Null:{"s3:x-amz-server-side-encryption-customer-algorithm":"false"}}}
  ] | map(. + {Effect:"Deny",Principal:"*",Action:"s3:PutObject",Resource:($bucket+"/*")})) and
  .archive_storage=={key_arn:$key,log_bucket:$archive.storage.log_bucket,log_delivery_statement:{
    Sid:"DeliverRehearsalArchiveAccessLogs",Effect:"Allow",Principal:{Service:"logging.s3.amazonaws.com"},
    Action:"s3:PutObject",Resource:("arn:aws:s3:::"+$archive.storage.log_bucket+"/s3-access/"+$archive.bucket+"/*"),
    Condition:{ArnEquals:{"aws:SourceArn":$bucket},StringEquals:{"aws:SourceAccount":$archive.bucket_owner}}
  }} and
  all(.archive_bucket_policy.Statement[]; (.Action|[.]|flatten|all(test("^s3:"))))
' >/dev/null
with_storage | jq 'del(.archive.publication)' | jq -e -f "$renderer" |
  jq -e '(.archive_storage_key_policy_statements|length)==1 and (has("archive_publisher_identity_policy")|not)' >/dev/null
for invalid in '.archive.storage.key_arn=.key_arn' '.archive.storage.log_bucket=.archive.bucket' \
  '.archive.storage.key_arn|=sub("111122223333";"111122223334")' \
  '.archive.storage.key_arn|=sub("key/";"alias/")' 'del(.archive.storage.log_bucket)' '.archive.storage=null'; do
  invalid_input=$(with_storage | jq "$invalid")
  if jq -e -f "$renderer" <<<"$invalid_input" >/dev/null 2>&1; then
    printf '%s\n' 'Unsafe archive storage policy input was accepted.' >&2
    exit 1
  fi
done

printf '%s\n' 'Recovery role policy checks passed.'
