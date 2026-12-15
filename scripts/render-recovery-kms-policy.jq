# Input is one private JSON document. Output contains reviewable policies
# only. The operator supplies approved role ARNs for an existing key/account.
def role: type == "string" and test("\\Aarn:aws:iam::[0-9]{12}:role/[A-Za-z0-9_+=,.@/-]+\\z");
def account: split(":")[4];
def kms_key:
  type == "string" and test("\\Aarn:aws:kms:[a-z0-9-]+:[0-9]{12}:key/([a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}|mrk-[a-f0-9]{32})\\z");
def bucket_name:
  type=="string" and test("\\A[a-z0-9][a-z0-9-]{1,61}[a-z0-9]\\z");
def base_keys: ["custodian","environment","key_arn","packager","recoverer","rotation_admin"];
def publication_roles:
  if (.archive|has("publication")) then [.archive.publication.host_role,.archive.publication.publisher] else [] end;
def principals: [.custodian,.packager,.recoverer,.rotation_admin] +
  (if has("runner") then [.runner,.trigger] else [] end) +
  (if has("archive") then [.archive.reader] + publication_roles else [] end);
def archive($capsule_key):
  . as $archive |
  ["bucket","bucket_owner","reader","retention_days"] as $names |
  type=="object" and (del(.publication,.storage)|keys)==$names and
  ((has("publication")|not) or (.publication|type=="object" and keys==["host_role","publisher"])) and
  ((has("storage")|not) or (.storage|type=="object" and keys==["key_arn","log_bucket"] and
    (.key_arn|kms_key and .!=$capsule_key and account==$archive.bucket_owner) and
    (.log_bucket|bucket_name and .!=$archive.bucket))) and
  (.bucket | bucket_name) and
  (.bucket_owner | type=="string" and test("\\A[0-9]{12}\\z")) and
  (.retention_days | type=="number" and .==floor and .>=1 and .<=36500);
def context($environment): {
  StringEquals: {
    "kms:EncryptionContext:environment": $environment,
    "kms:EncryptionContext:purpose": "platform-dr"
  },
  StringLike: {"kms:EncryptionContext:package": "????????????????????????????????"},
  "ForAllValues:StringEquals": {"kms:EncryptionContextKeys": ["environment","purpose","package"]},
  Null: {"kms:EncryptionContextKeys": "false"}
};
def cryptographic_actions: ["kms:Encrypt","kms:Decrypt","kms:ReEncrypt*","kms:GenerateDataKey*"];
def availability_actions: ["kms:DisableKey","kms:ScheduleKeyDeletion","kms:CreateGrant","kms:ReplicateKey","kms:UpdatePrimaryRegion"];
def capability($sid; $role; $action; $conditions):
  {Sid:$sid,Effect:"Allow",Principal:{AWS:$role},Action:[$action],Resource:"*",Condition:$conditions};
def identity_policy($statement; $key):
  {Version:"2012-10-17",Statement:[($statement | del(.Principal) | .Resource=$key)]};
def assume_trust($runner; $sid): {
  Sid:$sid,Effect:"Allow",Action:"sts:AssumeRole",
  Principal:{AWS:("arn:aws:iam::"+($runner|account)+":root")},
  Condition:{ArnEquals:{"aws:PrincipalArn":$runner}}
};
def archive_actions: ["sts:AssumeRole","sts:SetSourceIdentity"];
def archive_assume_condition: {StringLike:{"sts:SourceIdentity":("?"*64)}};
def archive_assume_permission($target; $sid): {
  Sid:$sid,Effect:"Allow",Action:archive_actions,Resource:$target,Condition:archive_assume_condition
};
def archive_trust($host; $sid):
  assume_trust($host;$sid) | .Action=archive_actions | .Condition+=archive_assume_condition;
def archive_prefix: "generations/${aws:SourceIdentity}/";
def archive_bucket_condition($owner): {StringEquals:{"s3:ResourceAccount":$owner}};
def storage_key_use($archive; $sid; $actions):
  ($archive.storage.key_arn | split(":")[3]) as $region |
  {Sid:$sid,Effect:"Allow",Action:$actions,Resource:$archive.storage.key_arn,
   Condition:{
     StringEquals:{"kms:ViaService":"s3.\($region).amazonaws.com"},
     StringLike:{"kms:EncryptionContext:aws:s3:arn":"arn:aws:s3:::\($archive.bucket)/generations/*"}
   }};

.key_arn as $capsule_key |
if type == "object" and (keys == base_keys or keys == (base_keys + ["runner","trigger"]) or
    (keys == (base_keys + ["archive","runner","trigger"]|sort) and (.archive|archive($capsule_key)))) and
    (.key_arn | kms_key) and
    (.environment | type == "string" and test("\\A[a-z][a-z0-9-]{0,40}\\z")) and
    (principals | all(.[]; role) and (length == (unique | length))) and
    ((.custodian|account) == (.key_arn|account)) and ((.rotation_admin|account) == (.key_arn|account))
then . else error("invalid key, environment or role separation") end
| . as $input
| context(.environment) as $conditions
| capability("WrapRecoveryPackage"; .packager; "kms:Encrypt"; $conditions) as $wrap
| capability("OpenRecoveryPackage"; .recoverer; "kms:Decrypt"; $conditions) as $open
| {
  key_policy: {
    Version:"2012-10-17",
    Statement:[
      {Sid:"MaintainReviewedKeyPolicy",Effect:"Allow",Principal:{AWS:.custodian},
       Action:["kms:DescribeKey","kms:GetKeyPolicy","kms:PutKeyPolicy","kms:CancelKeyDeletion"],Resource:"*"},
      {Sid:"MaintainRotation",Effect:"Allow",Principal:{AWS:.rotation_admin},
       Action:["kms:DescribeKey","kms:GetKeyRotationStatus","kms:EnableKeyRotation"],Resource:"*"},
      {Sid:"SeparateKeyManagementFromCryptography",Effect:"Deny",
       Principal:{AWS:([.custodian,.rotation_admin] + (if has("runner") then [.runner,.trigger] else [] end) +
         (if has("archive") then [.archive.reader] + publication_roles else [] end))},
       Action:cryptographic_actions,Resource:"*"},
      {Sid:"ProtectRecoveryKeyAvailability",Effect:"Deny",Principal:{AWS:"*"},
       Action:availability_actions,Resource:"*"},
      $wrap,
      $open
    ]
  },
  administrator_guard_identity_policy:{Version:"2012-10-17",Statement:[
    {Sid:"DenyKeyUseAndAvailabilityChanges",Effect:"Deny",Action:(cryptographic_actions+availability_actions),
     Resource:$input.key_arn},
    {Sid:"DenyAssumingRecoveryKeyUserRoles",Effect:"Deny",Action:"sts:AssumeRole",
     Resource:[$input.packager,$input.recoverer]}
  ]},
  packager_identity_policy:identity_policy($wrap; $input.key_arn),
  recovery_identity_policy:identity_policy($open; $input.key_arn)
}
| if $input | has("runner") then . + {
    recovery_role_runner_trust_statement:assume_trust($input.runner;"AdmitDedicatedRecoveryRunner"),
    runner_identity_policy:{Version:"2012-10-17",Statement:[
      {Sid:"AssumeOnlyTheRecoveryRole",Effect:"Allow",Action:"sts:AssumeRole",Resource:$input.recoverer}
    ]}
  } else . end
| if $input | has("archive") then
    $input.archive as $archive |
    ("arn:aws:s3:::"+$archive.bucket+"/"+archive_prefix+"*") as $scope |
    {Sid:"ReadApprovedArchiveVersions",Effect:"Allow",Action:"s3:GetObjectVersion",Resource:$scope,
     Condition:archive_bucket_condition($archive.bucket_owner)} as $read |
    .runner_identity_policy.Statement += [
      archive_assume_permission($archive.reader;"AssumeReadOnlyArchiveRole")] |
    . + {
      archive_reader_trust_statement:archive_trust($input.runner;"AdmitDedicatedArchiveRunner"),
      archive_reader_identity_policy:{Version:"2012-10-17",Statement:[$read]},
      archive_bucket_policy_statement:($read+{Principal:{AWS:$archive.reader}}),
      archive_location:($archive | {bucket,bucket_owner,reader_role_arn:.reader}),
      archive_object_lock_configuration:{
        ObjectLockEnabled:"Enabled",Rule:{DefaultRetention:{Mode:"COMPLIANCE",Days:$archive.retention_days}}
      }
    }
  else . end
| if $input.archive | has("publication") then
    $input.archive as $archive |
    $archive.publication as $publisher |
    ("arn:aws:s3:::"+$archive.bucket) as $bucket |
    archive_prefix as $prefix |
    ($bucket+"/"+$prefix+"*") as $scope |
    archive_bucket_condition($archive.bucket_owner) as $owner |
    [
      {Sid:"ReadArchiveLockConfiguration",Effect:"Allow",Action:"s3:GetBucketObjectLockConfiguration",Resource:$bucket,
       Condition:($owner+{Null:{"aws:SourceIdentity":"false"}})},
      {Sid:"ListApprovedArchiveVersions",Effect:"Allow",Action:"s3:ListBucketVersions",Resource:$bucket,
       Condition:($owner+{StringLike:{"s3:prefix":($prefix+"*")}})},
      {Sid:"PublishAndVerifyApprovedArchive",Effect:"Allow",
       Action:["s3:PutObject","s3:AbortMultipartUpload","s3:GetObjectVersion","s3:GetObjectRetention"],Resource:$scope,
       Condition:$owner},
      {Sid:"RequireConditionalArchiveCreation",Effect:"Deny",Action:"s3:PutObject",Resource:$scope,
       Condition:{StringNotEquals:{"s3:if-none-match":"*"},Bool:{"s3:ObjectCreationOperation":"true"}}}
    ] as $grants |
    . + {
      archive_publisher_trust_statement:archive_trust($publisher.host_role;"AdmitDedicatedArchivePublisherHost"),
      archive_publisher_host_identity_policy:{Version:"2012-10-17",Statement:[
        archive_assume_permission($publisher.publisher;"AssumeOnlyTheArchivePublisherRole")
      ]},
      archive_publisher_identity_policy:{Version:"2012-10-17",Statement:$grants},
      archive_publisher_bucket_policy_statements:($grants | map(. + {Principal:{AWS:$publisher.publisher}})),
      archive_incomplete_upload_lifecycle_rule:{
        ID:"AbortIncompleteRecoveryArchiveUploads",Status:"Enabled",Filter:{Prefix:"generations/"},
        AbortIncompleteMultipartUpload:{DaysAfterInitiation:1}
      }
    } |
    .archive_location.publisher_role_arn=$publisher.publisher
  else . end
| if $input | has("archive") then
    ("arn:aws:s3:::"+$input.archive.bucket) as $bucket |
    .archive_bucket_policy = {Version:"2012-10-17",Statement:([
      {Sid:"RequireArchiveTls",Effect:"Deny",Principal:"*",Action:"s3:*",
       Resource:[$bucket,$bucket+"/*"],Condition:{Bool:{"aws:SecureTransport":"false"}}},
      .archive_bucket_policy_statement
    ]+(.archive_publisher_bucket_policy_statements // []))}
  else . end
| if $input.archive | has("storage") then
    $input.archive as $archive |
    ("arn:aws:s3:::"+$archive.bucket+"/*") as $objects |
    "s3:x-amz-server-side-encryption" as $algorithm |
    "s3:x-amz-server-side-encryption-aws-kms-key-id" as $key_header |
    # Headerless writes inherit the bucket default. An explicit aws:kms
    # request without a key uses the AWS-managed key on general purpose S3.
    .archive_bucket_policy.Statement += ([
      {Sid:"DenyArchiveEncryptionOverride",Condition:{Null:{($algorithm):"false"},StringNotEquals:{($algorithm):"aws:kms"}}},
      {Sid:"DenyArchiveKmsWithoutApprovedKey",Condition:{StringEquals:{($algorithm):"aws:kms"},Null:{($key_header):"true"}}},
      {Sid:"DenyDifferentArchiveKmsKey",Condition:{Null:{($key_header):"false"},StringNotEquals:{($key_header):$archive.storage.key_arn}}},
      {Sid:"DenyArchiveCustomerProvidedKey",Condition:{Null:{"s3:x-amz-server-side-encryption-customer-algorithm":"false"}}}
    ] | map(. + {Effect:"Deny",Principal:"*",Action:"s3:PutObject",Resource:$objects})) |
    storage_key_use($archive;"ReadArchiveObjectsViaS3";["kms:Decrypt"]) as $read |
    .archive_reader_identity_policy.Statement += [$read] |
    .archive_storage_key_policy_statements = [($read+{Resource:"*",Principal:{AWS:$archive.reader}})] |
    if $archive | has("publication") then
      storage_key_use($archive;"PublishArchiveObjectsViaS3";["kms:Decrypt","kms:GenerateDataKey"]) as $publish |
      .archive_publisher_identity_policy.Statement += [$publish] |
      .archive_storage_key_policy_statements += [($publish+{Resource:"*",Principal:{AWS:$archive.publication.publisher}})]
    else . end |
    .archive_storage = {
      key_arn:$archive.storage.key_arn,
      log_bucket:$archive.storage.log_bucket,
      log_delivery_statement:{
        Sid:"DeliverRehearsalArchiveAccessLogs",Effect:"Allow",Principal:{Service:"logging.s3.amazonaws.com"},
        Action:"s3:PutObject",Resource:"arn:aws:s3:::\($archive.storage.log_bucket)/s3-access/\($archive.bucket)/*",
        Condition:{
          ArnEquals:{"aws:SourceArn":"arn:aws:s3:::\($archive.bucket)"},
          StringEquals:{"aws:SourceAccount":$archive.bucket_owner}
        }
      }
    }
  else . end
