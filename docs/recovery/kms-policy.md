# AWS KMS policy for independent recovery

The renderer prepares the policies for a dedicated symmetric recovery key. It
produces a key policy and separate encrypt-only and decrypt-only IAM policies
for review. It performs no AWS operations.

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
The key policy and both IAM policy attachments need separate approval.
The activation path needs independent AWS IAM administration because the
tenant controller runs on Platform.

Before adoption, review the complete role trust paths and existing consumers,
the independent operator sign-in route, AWS policy-lockout protection, and the
separate authority needed for a policy change. Validate the applicable
organization controls. Provider-side verification and resource creation each
require approval. This example lives outside the reconciled tenant.

[AWS KMS access guidance](https://docs.aws.amazon.com/prescriptive-guidance/latest/aws-kms-best-practices/access.html) · [AWS CLI instance role credentials](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-metadata.html)
