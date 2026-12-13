# Input is one private JSON document. Output contains reviewable policies
# only. The operator supplies approved role ARNs for an existing key/account.
def role: type == "string" and test("\\Aarn:aws:iam::[0-9]{12}:role/[A-Za-z0-9_+=,.@/-]+\\z");
def account: split(":")[4];
def base_keys: ["custodian","environment","key_arn","packager","recoverer","rotation_admin"];
def principals: [.custodian,.packager,.recoverer,.rotation_admin] +
  (if has("runner") then [.runner,.trigger] else [] end);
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

if type == "object" and (keys == base_keys or keys == (base_keys + ["runner","trigger"])) and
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
       Principal:{AWS:([.custodian,.rotation_admin] + (if has("runner") then [.runner,.trigger] else [] end))},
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
    recovery_role_runner_trust_statement: {
      Sid:"AdmitDedicatedRecoveryRunner",Effect:"Allow",Action:"sts:AssumeRole",
      Principal:{AWS:("arn:aws:iam::" + ($input.runner|account) + ":root")},
      Condition:{ArnEquals:{"aws:PrincipalArn":$input.runner}}
    },
    runner_identity_policy:{Version:"2012-10-17",Statement:[
      {Sid:"AssumeOnlyTheRecoveryRole",Effect:"Allow",Action:"sts:AssumeRole",Resource:$input.recoverer}
    ]}
  } else . end
