# Input is one private JSON document. Output contains reviewable policies
# only. The operator supplies approved role ARNs for an existing key/account.
def role: type == "string" and test("\\Aarn:aws:iam::[0-9]{12}:role/[A-Za-z0-9_+=,.@/-]+\\z");
def account: split(":")[4];
def base_keys: ["custodian","environment","key_arn","packager","recoverer","rotation_admin"];
def principals: [.custodian,.packager,.recoverer,.rotation_admin] +
  (if has("runner") then [.runner,.trigger] else [] end) +
  (if has("archive") then [.archive.reader] else [] end);
def archive:
  type=="object" and keys==["bucket","bucket_owner","generation_sha256","reader","retention_days"] and
  (.bucket | type=="string" and test("\\A[a-z0-9][a-z0-9-]{1,61}[a-z0-9]\\z")) and
  (.bucket_owner | type=="string" and test("\\A[0-9]{12}\\z")) and
  (.generation_sha256 | type=="string" and test("\\A[a-f0-9]{64}\\z")) and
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
def capability($sid; $role; $action; $conditions):
  {Sid:$sid,Effect:"Allow",Principal:{AWS:$role},Action:[$action],Resource:"*",Condition:$conditions};
def identity_policy($statement; $key):
  {Version:"2012-10-17",Statement:[($statement | del(.Principal) | .Resource=$key)]};
def runner_trust($runner; $sid): {
  Sid:$sid,Effect:"Allow",Action:"sts:AssumeRole",
  Principal:{AWS:("arn:aws:iam::"+($runner|account)+":root")},
  Condition:{ArnEquals:{"aws:PrincipalArn":$runner}}
};

if type == "object" and (keys == base_keys or keys == (base_keys + ["runner","trigger"]) or
    (keys == (base_keys + ["archive","runner","trigger"]|sort) and (.archive|archive))) and
    (.key_arn | type == "string" and test("\\Aarn:aws:kms:[a-z0-9-]+:[0-9]{12}:key/([a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}|mrk-[a-f0-9]{32})\\z")) and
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
         (if has("archive") then [.archive.reader] else [] end))},
       Action:["kms:Encrypt","kms:Decrypt","kms:ReEncrypt*","kms:GenerateDataKey*"],Resource:"*"},
      {Sid:"ProtectRecoveryKeyAvailability",Effect:"Deny",Principal:{AWS:"*"},
       Action:["kms:DisableKey","kms:ScheduleKeyDeletion","kms:CreateGrant","kms:ReplicateKey","kms:UpdatePrimaryRegion"],Resource:"*"},
      $wrap,
      $open
    ]
  },
  packager_identity_policy:identity_policy($wrap; $input.key_arn),
  recovery_identity_policy:identity_policy($open; $input.key_arn)
}
| if $input | has("runner") then . + {
    recovery_role_runner_trust_statement:runner_trust($input.runner;"AdmitDedicatedRecoveryRunner"),
    runner_identity_policy:{Version:"2012-10-17",Statement:[
      {Sid:"AssumeOnlyTheRecoveryRole",Effect:"Allow",Action:"sts:AssumeRole",Resource:$input.recoverer}
    ]}
  } else . end
| if $input | has("archive") then
    $input.archive as $archive |
    ("arn:aws:s3:::"+$archive.bucket+"/generations/"+$archive.generation_sha256+"/*") as $scope |
    {Sid:"ReadApprovedArchiveVersions",Effect:"Allow",Action:"s3:GetObjectVersion",Resource:$scope} as $read |
    .runner_identity_policy.Statement += [
      {Sid:"AssumeReadOnlyArchiveRole",Effect:"Allow",Action:"sts:AssumeRole",Resource:$archive.reader}] |
    . + {
      archive_reader_trust_statement:runner_trust($input.runner;"AdmitDedicatedArchiveRunner"),
      archive_reader_identity_policy:{Version:"2012-10-17",Statement:[$read]},
      archive_bucket_policy_statement:($read+{Principal:{AWS:$archive.reader}}),
      archive_location:($archive | {bucket,bucket_owner,generation_sha256,reader_role_arn:.reader}),
      archive_object_lock_configuration:{
        ObjectLockEnabled:"Enabled",Rule:{DefaultRetention:{Mode:"COMPLIANCE",Days:$archive.retention_days}}
      }
    }
  else . end
