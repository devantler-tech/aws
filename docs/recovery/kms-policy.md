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

Before adoption, review the complete role trust paths and existing consumers,
the independent operator sign-in route, AWS policy-lockout protection, and the
separate authority needed for a policy change. Validate the applicable
organization controls. Provider-side verification and resource creation each
require approval. This example lives outside the reconciled tenant.

[AWS KMS access guidance](https://docs.aws.amazon.com/prescriptive-guidance/latest/aws-kms-best-practices/access.html)
