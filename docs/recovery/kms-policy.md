# AWS KMS policy for independent recovery

The renderer prepares the policies for a dedicated symmetric recovery key. It
produces the key policy, encrypt-only and decrypt-only IAM policies, and a
deny-only IAM policy for the two administrator roles. It performs no AWS
operations.

Render from the checked-in example, or use an approved private mapping of the
key and roles for a proposed adoption.

```sh
jq -e -f scripts/render-recovery-kms-policy.jq docs/recovery/kms-policy-input.example.json
```

The renderer requires four distinct roles. The key-policy custodian and the
rotation administrator cannot encrypt or decrypt with the recovery key. The
writer encrypts and the emergency operator decrypts. Both permissions apply
only with the recovery encryption context. The key policy denies disabling,
scheduled deletion, new grants, and replica changes under this policy.

A custodian with `kms:PutKeyPolicy` can replace the key policy. Before
granting that authority, have a separate IAM administrator attach
`administrator_guard_identity_policy` to the custodian and rotation roles.
The explicit IAM deny applies to cryptography and destructive changes for the
exact recovery key, even if the custodian later changes the key policy. It
also denies assumption of the approved packager and recoverer roles. Keep
control of the guard, IAM role trust, role chaining and delegation with the
separate IAM administrator. Verify that neither key administrator can change
its attachments or reach a principal with key-use authority. Independent
IAM administration remains a recovery trust anchor.
[AWS KMS administrator permissions](https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-default.html) · [AWS policy evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html)

For an approved EC2 recovery runner, include both `runner` and `trigger`.
The runner is the role on the instance profile. The trigger is the
separate principal allowed to request recovery. The renderer refuses any
principal reused across the two roles or the four base roles.

The runner receives an identity policy permitting assumption of exactly
the recovery role. The matching trust statement requires the exact runner
principal and belongs alongside the approved existing trust statements.
Both the runner's source role and the trigger are denied direct KMS
cryptographic actions on the recovery key. Only the assumed recovery role
gets decrypt authority. Keep trigger access limited to the approved entry
point, with no arbitrary commands, interactive access to the runner or
access to its instance metadata.

Configure the approved runner's named AWS profile with the recovery role
ARN and `credential_source = Ec2InstanceMetadata`. Require IMDSv2 on the
instance, and verify in the isolated rehearsal that the agent's trigger
principal cannot assume the role, read runner credentials or decrypt.
Use the [runner host plan](runner-host.md) to verify an existing instance
or prepare the request for a separately authorized rehearsal runner.
The key policy and all IAM policy attachments need separate approval.
The activation path needs independent AWS IAM administration because the
tenant controller runs on Platform.

Before adoption, review the complete role trust paths and existing consumers,
the independent operator sign-in route, AWS policy-lockout protection, and the
separate authority needed for a policy change. Validate the applicable
organization controls. On an approved isolated key, verify the guard denies
key-use and key-user role assumption for both administrators, including when
the isolated key policy would permit either administrator to decrypt. Verify
that the approved recoverer can still decrypt with the bound context.
Provider-side verification and resource creation each require approval. This
example lives outside the reconciled tenant.

[AWS KMS access guidance](https://docs.aws.amazon.com/prescriptive-guidance/latest/aws-kms-best-practices/access.html) · [AWS CLI instance role credentials](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-metadata.html)

## Prepare the isolated S3 archive

Review the [rehearsal archive template](rehearsal-archive.cfn.yaml) offline.
It creates one dedicated bucket with versioning, COMPLIANCE retention,
customer-managed server-side encryption, enforced bucket ownership and
public access blocked. The template retains the bucket during stack
deletion or replacement. The storage key encrypts S3 objects. The
separate capsule key controls access to the recovery identities.
Keep an independent encrypted copy for recovery when AWS KMS or S3 is
unavailable.

```sh
cfn-lint -r eu-central-1 -t docs/recovery/rehearsal-archive.cfn.yaml
trivy config --cf-params docs/recovery/rehearsal-archive.parameters.example.json \
  docs/recovery/rehearsal-archive.cfn.yaml
```

The checked-in scan parameters use synthetic values. Prepare the real
parameters from the approved private plan.

In the private approval record, bind the bucket name, account, region,
approved retention days, storage key ARN, access-log destination, expected
charges and cleanup owner. Use matching values in the template and renderer
input, with `archive.storage` containing `key_arn` and `log_bucket`. Approve a
symmetric storage key in the bucket's account and region. That key is distinct
from the recovery capsule key. Keep S3 Bucket Keys disabled so KMS receives
the object ARN in its encryption context.
Before creating a change set, confirm the account through STS and verify
that the bucket name is new and reserved for the synthetic rehearsal.
Obtain separate AWS approval for the bucket, policy changes and charges.
Execute only a reviewed change set that creates the one dedicated bucket.
[CloudFormation bucket resource](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-s3-bucket.html) · [S3 KMS encryption context](https://docs.aws.amazon.com/AmazonS3/latest/userguide/specifying-kms-encryption.html)

Before creating the archive, verify the approved access-log destination is a
separate bucket in the same account and region with S3-managed encryption,
public access blocked, and no Object Lock or default retention. An operator
with authority over the destination adds `archive_storage.log_delivery_statement`
to its reviewed policy. The statement restricts log delivery to the source
archive, source account and its dedicated prefix. Verify delivery through the
approved audit path after the first synthetic operations.
[S3 server access log delivery](https://docs.aws.amazon.com/AmazonS3/latest/userguide/enable-server-access-logging.html)

From the direct operator session, use the expected account on S3 reads of
versioning, encryption, ownership controls, public access block, Object
Lock, lifecycle and the access-log destination. Compare Object Lock to `archive_object_lock_configuration` and
the lifecycle to the single incomplete upload rule. The complete
`archive_bucket_policy` adds a TLS requirement to the approved version
reader and optional publisher statements. Review and attach it only to
the exact new rehearsal bucket, then read it back before allowing upload.
With `archive.storage`, the policy lets uploads inherit the bucket default
and requires `aws:kms` with the full approved key ARN when a client supplies
an encryption algorithm. It also refuses a different KMS key or a
customer-provided key. Verify both single and multipart uploads using the
default, and confirm provider rejection of an unapproved encryption request.
[S3 policy for TLS](https://docs.aws.amazon.com/AmazonS3/latest/userguide/amazon-s3-policy-keys.html#example-bucket-policies-use-case-ssl)

Add `archive_storage_key_policy_statements` to the reviewed policy of the
exact storage key. The matching identity policies allow the reader to
decrypt via S3 and the publisher to generate a data key and decrypt via S3
for the approved archive's generation objects. S3 version and generation
scope remain enforced by the bucket and identity policies. Use the storage
key ARN in the publisher plan and verify the provider recovers the exact
published bytes. Exercise direct KMS denial and wrong-archive denial.
[KMS via-service conditions](https://docs.aws.amazon.com/kms/latest/developerguide/conditions-kms.html#conditions-kms-via-service)

Verify that an independently retained audit trail records object operations
for this bucket. If the existing CloudTrail trail lacks coverage, include a
bucket-scoped data event selector and its charges in the rehearsal approval.
Read back the synthetic upload, version read and cleanup events alongside
the runner's sanitized receipts.
[CloudTrail events for S3](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)

Record each rehearsal object's version and retain-until time. Remove the
test versions and any delete markers only after the recorded retention
ends. Verify the archive is empty, reconcile remaining charges and record
the approved disposition of the bucket. A deleted stack can leave the
retained bucket behind.

## Authorize reads from the independent S3 archive

To review the runner's archive access in the same ceremony, include
`runner` and `trigger` and add an `archive` object with the approved
`bucket`, `bucket_owner`, distinct IAM `reader` role ARN, and approved
`retention_days`. The reader must differ from
all the KMS roles, the runner instance profile and the trigger.

The renderer emits an archive reader identity policy and a separate
bucket-policy statement scoped to `s3:GetObjectVersion` in the approved
bucket account. The role trust requires the dedicated runner and a
64-character STS source identity. The runner supplies the signed
generation's digest. The S3 policy resolves that source identity to
one generation prefix for the session. The recovery key policy denies
cryptographic operations to the archive reader. The runner's archive
descriptor includes the expected bucket account from `archive_location`.
[AWS STS source identity](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_monitor.html) · [Versioned S3 reads and required permissions](https://docs.aws.amazon.com/cli/latest/reference/s3api/get-object.html)

`archive_object_lock_configuration` is a reviewable COMPLIANCE retention
proposal for the designated archive bucket. Before adoption, confirm the
approved retention period, ownership, encryption mode and effects on the
existing bucket. Enable or change Object Lock only with separate
authorization. The archive custodian verifies the retention and exact
version of each published object before distributing the receipt. Keep
the archive reader outside the publisher and retention policies. Test
that it can read the pinned version after a newer version or delete
marker is present. Verify denial for an assume request without the
source identity and for a version read under a different generation
prefix using the same session. Also exercise denial for list, current
version read, write, delete, retention change and capsule decryption.
[S3 Object Lock and versioning](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html)

## Authorize generation publication

For the dedicated publisher, add `archive.publication` with distinct
`host_role` and `publisher` role ARNs. The archive publisher host can
assume only the publication role from this policy. The recovery runner,
the archive reader and the key users keep their existing grants.

Review the publisher's identity and bucket statements together. They
scope version discovery, creation, abort, readback and retention checks
to the approved bucket account and the generation prefix corresponding
to the publisher's STS source identity. Use the same reviewed policies
for subsequent generations. Bucket lock configuration is readable
for preflight. Conditional creation prevents retries from
writing a new version of an existing object. The policy applies the
condition at the end of a multipart transfer. The deny on the recovery
key also covers the publisher and its host.
[S3 policies for conditional writes](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes-enforce.html)

The lifecycle output proposes one rule for the dedicated archive bucket.
It cleans incomplete multipart uploads under `generations/` after one
day. It has no expiration action for completed objects. Review that rule,
the expected upload window, retention and storage charges before approving
provider changes. Exercise conditional write, abort, wrong-version and
retention cases on isolated data.
