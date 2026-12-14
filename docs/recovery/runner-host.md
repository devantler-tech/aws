# Prepare the independent AWS recovery runner

Use the direct AWS operator session and the independent Platform runbook
to prepare the runner for an isolated rehearsal. The agent's machine principal
can request a recovery stage through the runner. A separate AWS operator owns
the instance, networking and instance profile.
[Independent Platform runbook](https://github.com/devantler-tech/platform/blob/17191e12f3644a5e66f7d66fbac9442ed69f0e57/docs/dr/independent-recovery.md)

## Prepare the isolated network

Reuse a private subnet and security group when the operator can verify the
required route and traffic controls. If none are available, review the
[rehearsal network template](runner-network.cfn.yaml) offline.

```sh
cfn-lint -r eu-central-1 -t docs/recovery/runner-network.cfn.yaml
```

Choose a private `/24` that does not overlap Platform, Hetzner, the tunnel,
or Kubernetes pod and service networks. Bind the approved AWS account, region,
Availability Zone and Hetzner gateway public IPv4 `/32` and UDP port in the
private plan. Include the NAT gateway, public IPv4 address, expected data
charges, rehearsal window and exact cleanup owner in the approval. Keep the
gateway's WireGuard ingress closed while allocating its approved public
address. After AWS approval, create and review a CloudFormation change set in
the direct operator session. Execute only the reviewed change set under that
approval.
[NAT and address pricing](https://aws.amazon.com/vpc/pricing/)

The private subnet routes outbound traffic through one NAT gateway in the
same Availability Zone. The runner security group has no ingress and allows
IPv4 TCP 443 and UDP to the single approved tunnel peer. Enforce permitted TLS
destinations and link-local metadata access on the host. The runner initiates
the WireGuard session. Verify the trigger reaches only the restricted listener
through the approved private route and that public ingress is closed before
granting trigger access. The network template supplies routing and the
security group. The runner and gateway host configurations supply the tunnel
and the listener.
[NAT gateway behavior](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-nat-gateway.html) · [Link-local access](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/using-instance-addressing.html)

Record `RunnerSubnetId` and `RunnerSecurityGroupId` in the host plan. Compare
`AvailabilityZone` with the journal volume. Open WireGuard on the gateway
only to the approved runner `NatPublicIpv4` from the stack outputs and the
authorized caller host's public egress address. Apply the gateway's private
forwarding rule for the caller's tunnel address and the runner's trigger
listener. Use periodic outbound WireGuard probes to preserve the NAT
mapping and prove the first authorized trigger after a quiet period.
Keep stack outputs in the private approval record. This layout uses a single
Availability Zone and serves the isolated rehearsal. Before cleanup, remove
the approved rehearsal runner and confirm
that its journal has the approved disposition. Then remove the run-owned
network stack and verify that the NAT gateway and public IPv4 allocation are
gone. For a reused network, record the resources as retained.

## Bind the runner to the approved plan

Copy the [synthetic plan](runner-host-plan.example.json) to a private operator
directory. Fill in the approved account, region, subnet, security groups,
instance profile and role. Use the role approved for [recovery and archive
access](kms-policy.md). Bind the exact Linux AMD64 AMI, instance type, EBS root
device and disk size, the retained journal volume and its attachment device,
and the reviewed runner kit and generation digests.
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
tags the instance and root volume with the attempt, generation and runner
kit. EC2 can remove the root disk when it terminates the runner.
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

## Retain the journal across runner replacement

Use an existing approved encrypted EBS volume for the journal. If none is
available, include the volume and its storage charges in the rehearsal
approval. The plan binds the exact EBS volume and attachment device. Check
that the volume is in the runner's Availability Zone with Multi-Attach
disabled. Before attaching it under the approved scope, verify that it has
no attachments. Check that the completed attachment has
`DeleteOnTermination=false`. Mount the approved filesystem at
`/var/lib/platform-recovery` by its filesystem UUID. Match the guest device
to the approved EBS volume ID before applying the host configuration.
[Attach EBS volumes](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-attaching-volume.html) · [Preserve EBS data on termination](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/preserving-volumes-on-termination.html)

For replacement, close the old request listener and wait for or stop
active workers. Verify the journal has no writer, unmount the filesystem,
and verify the volume is detached before attaching it to the approved
replacement in the same Availability Zone. Keep the runner's numeric user
and group IDs consistent by using the approved image with the service
accounts already created. Read back the mounted filesystem and its
preserved state before restoring trigger access.
Retain the journal across the rehearsal until the cleanup owner authorizes
an explicit disposition for that volume.

## Verify the resulting host

Using approved reads, save `sts get-caller-identity`, `ec2 describe-instances`
for the exact instance, `iam get-instance-profile` for the expected profile
and `ec2 describe-volumes` for both the root and retained journal volumes.
Keep the provider responses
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
settings, expected profile and role, and both encrypted volumes attached
to that instance in the same Availability Zone. It checks that EC2 will
retain the journal and that it has exactly one attachment. The receipt
exposes only the verified plan digest.
The synthetic fixture exercises both runner paths and rejects mismatched
account, role, network, metadata and disk readbacks, including a stale
journal attachment after runner replacement. The AWS CLI accepted
the rendered request in output-skeleton mode in a network-disabled Linux
namespace.

Before granting the agent a short-lived trigger certificate, test the
runner's pinned SSH host key, private route, host firewall rule for both
metadata addresses, and worker-only access to the intended AWS roles.
Record provider inventory and cleanup by exact resource ID in the private
rehearsal record. Keep the reused runner and its dependencies available.
