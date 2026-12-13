# Prepare the independent AWS recovery runner

Use the direct AWS operator session and the independent Platform runbook
to prepare the runner for an isolated rehearsal. The agent's machine principal
can request a recovery stage through the runner. A separate AWS operator owns
the instance, networking and instance profile.
[Independent Platform runbook](https://github.com/devantler-tech/platform/blob/17191e12f3644a5e66f7d66fbac9442ed69f0e57/docs/dr/independent-recovery.md)

## Bind the runner to the approved plan

Copy the [synthetic plan](runner-host-plan.example.json) to a private operator
directory. Fill in the approved account, region, subnet, security groups,
instance profile and role. Use the role approved for [recovery and archive
access](kms-policy.md). Bind the exact Linux AMD64 AMI, instance type, EBS root
device and disk size, and the reviewed runner kit and generation digests.
Check the AMI owner and its root disk layout in the approved account. Confirm
that the subnet and security groups provide the private route to the runner
and allow only the approved recovery traffic. Check that the subnet leaves
automatic IPv6 assignment disabled for this IPv4 runner.

Reuse an available approved runner by setting `existing_instance_id` to its
exact EC2 instance ID and proceeding to verification. For a new rehearsal
runner, leave the ID null and render a request for approval.

```sh
umask 077
bash scripts/recovery-runner-host.sh render "$PRIVATE_PLAN" >"$NEW_REQUEST"
```

The request describes one private instance with an encrypted gp3 root disk
and IMDSv2. It uses the canonical plan digest as the EC2 client token and
tags the instance and volume with the attempt, generation and runner kit.
The image supplies the reviewed host configuration. The request has no SSH
key pair or user data.

Obtain separate authorization for the exact request, approved account and
region, expected EC2 and storage charges, trial window and cleanup owner
before launching. From the direct operator session, verify the AWS account
with STS and the region against the plan. Then use only the approved request
with `aws ec2 run-instances --cli-input-json`. A retry uses the same account,
region, subnet and unchanged request. EC2 treats the client token as zonal
when the request specifies a subnet. A changed scope requires fresh approval.
[EC2 idempotency](https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-idempotency.html) · [EC2 launch request](https://docs.aws.amazon.com/cli/latest/reference/ec2/run-instances.html) · [EC2 metadata settings](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-IMDS-new-instances.html)

## Verify the resulting host

Using approved reads, save `sts get-caller-identity`, `ec2 describe-instances`
for the exact instance, `iam get-instance-profile` for the expected profile
and `ec2 describe-volumes` for its root volume. Keep the provider responses
in the private operator directory. Combine the unmodified JSON responses
for the offline verifier.

```sh
jq -n --slurpfile identity "$IDENTITY_JSON" --slurpfile instances "$INSTANCES_JSON" \
  --slurpfile profile "$PROFILE_JSON" --slurpfile volumes "$VOLUMES_JSON" \
  '{identity:$identity[0],instances:$instances[0],profile:$profile[0],volumes:$volumes[0]}' \
  >"$NEW_PRIVATE_READBACK"
bash scripts/recovery-runner-host.sh verify "$PRIVATE_PLAN" "$NEW_PRIVATE_READBACK"
```

The verifier checks the account, original launch token and tags or exact
existing instance ID, private interface and security groups, applied metadata
settings, expected profile and role, and the encrypted root volume attached
to that instance. The receipt exposes only the verified plan digest.
The synthetic fixture exercises both runner paths and rejects mismatched
account, role, network, metadata and disk readbacks. The AWS CLI accepted
the rendered request in output-skeleton mode in a network-disabled Linux
namespace.

Before granting the agent a short-lived trigger certificate, test the
runner's pinned SSH host key, private route, host firewall rule for both
metadata addresses, and worker-only access to the intended AWS roles.
Record provider inventory and cleanup by exact resource ID in the private
rehearsal record. Keep the reused runner and its dependencies available.
