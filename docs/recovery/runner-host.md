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
private plan. Bind a regional customer-managed IPv4 prefix list to the exact
reviewed HTTPS destinations. Record its ID, owner, version and entries in the
private plan after checking the AWS endpoints used for bootstrap and recovery
and the approved Hetzner API path from the runner subnet. Refuse default or
unrelated ranges and verify that the list's maximum size fits the security
group rule quota. Match DNS and TLS reachability to the reviewed destinations
before opening the runner. A destination change requires a reviewed list
update and fresh readback. [Prefix list quotas and versions](https://docs.aws.amazon.com/vpc/latest/userguide/managed-prefix-lists.html)

Bind the existing approved private CloudWatch log group and its dedicated
same-account delivery role. Verify the role's service trust and its approved
log destination. Include the NAT gateway, public IPv4 address, log delivery,
retention, expected data charges, rehearsal window and cleanup owner in the
approval. If any prerequisite needs provisioning, obtain that approval
before creating it. Keep the gateway's WireGuard ingress closed while
allocating its approved public address. After AWS approval, create and review
a CloudFormation change set in the direct operator session. Execute only the
reviewed change set under that approval.
[NAT and address pricing](https://aws.amazon.com/vpc/pricing/)

The private subnet routes outbound traffic through one NAT gateway in the
same Availability Zone. The runner security group has no ingress and allows
TCP 443 through the reviewed prefix list and UDP to the single approved
tunnel peer. Enforce permitted TLS
destinations and link-local metadata access on the host. The runner initiates
the WireGuard session. Verify the trigger reaches only the restricted listener
through the approved private route and that public ingress is closed before
granting trigger access. The network template supplies routing and the
security group. The runner and gateway host configurations supply the tunnel
and the listener.
[NAT gateway behavior](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-nat-gateway.html) · [Link-local access](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/using-instance-addressing.html)

Record the VPC, runner subnet and security group, route table, NAT gateway
and subnet, public IPv4 address and flow log from the stack outputs. Compare
the Availability Zone with the journal volume. Verify that the flow log belongs
to the new VPC, that delivery is active, and that accepted and rejected
traffic appears in the approved destination. Keep the destination and network
metadata in the private evidence. Open WireGuard on the gateway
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
gone and flow log delivery stopped. Keep the log group under the approved
retention policy. For a reused network, record the resources as retained.
[VPC Flow Logs delivery and pricing](https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs.html)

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

For an existing, separately approved runner, create a schema 1 plan from the
synthetic example. Set `existing_instance_id` to the exact EC2 instance ID and
remove the `bootstrap` and `network` objects. For example, with the approved
instance ID in `EXISTING_INSTANCE_ID` and the filled-in schema 3 draft in
`DRAFT_PLAN`:

```sh
umask 077
jq --arg instance "$EXISTING_INSTANCE_ID" \
  '.schema=1 | .existing_instance_id=$instance | del(.bootstrap,.network)' \
  "$DRAFT_PLAN" >"$PRIVATE_PLAN"
```

Proceed to host verification for this runner. The schema 1 receipt covers
instance, metadata, profile and volumes. Verify its live network controls
and that bootstrap access is closed in the direct operator session before
admitting it, and record those checks separately.

For a new rehearsal runner, leave the ID null. Use the private Session
Manager bootstrap below when a new runner needs its initial operator access.
Render a request for approval from the exact selected plan.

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

## Sign in as the direct recovery operator

For an existing AWS console role with CLI sign-in enabled, run the session
helper in a private terminal on the independent Linux operator host. Supply
the approved IAM role ARN and region from the private runner plan. Complete
the browser sign-in and enter the authorization response in that terminal.
The helper verifies the account and assumed role through STS, then emits a
status without the identity response. The temporary login cache, CLI
configuration and workspace stay on owner-only, swap-free RAM.

```sh
OPERATOR_STATE=/dev/shm/platform-recovery-aws-operator
OPERATOR_ROLE=$(jq -er '.bootstrap.operator_role_arn' "$PRIVATE_PLAN")
OPERATOR_REGION=$(jq -er '.region' "$PRIVATE_PLAN")
bash scripts/recovery-operator-session.sh login "$OPERATOR_STATE" "$OPERATOR_REGION" "$OPERATOR_ROLE"
bash scripts/recovery-operator-session.sh check "$OPERATOR_STATE" "$OPERATOR_REGION" "$OPERATOR_ROLE"
```

For approved operations, use `platform-recovery-operator` with
`AWS_CONFIG_FILE` set to `$OPERATOR_STATE/config`,
`AWS_LOGIN_CACHE_DIRECTORY` set to `$OPERATOR_STATE/login-cache`, and
`AWS_SHARED_CREDENTIALS_FILE=/dev/null`. The sign-in status establishes
operator identity. Keep the provider, spend and restore approvals defined
in the rehearsal plan. Use `logout` with the same arguments at the end to
close the local session and clear its RAM workspace. For accounts that use
IAM Identity Center, follow the approved SSO profile procedure.
[AWS CLI console sign-in](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sign-in.html) · [STS caller identity](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html)

## Prepare a fresh runner via private Session Manager access

For a new private runner, use plan `schema: 3` and bind both the `network` and
`bootstrap` objects using the synthetic example. Inspect the inputs and the
network's current provider state before launch.
Keep the main `instance_profile_arn` and `role_arn` for recovery. In
`bootstrap`, set `instance_profile_arn` and `role_arn` to a separate profile
and role for Systems Manager Agent. Set `operator_role_arn` to the distinct
role for the direct operator, `session_document` to the approved account's
standard shell document name, and `session_document_version` to its approved
numeric default version as a string. Set `not_before` and `not_after` to the
approved window in UTC `YYYY-MM-DDTHH:MM:SSZ` format. Approve both profiles, the direct
operator role, the pinned image with Systems Manager Agent, the exact
document contents and session preferences, and any resource or data charges.
Retain the launch and verification flows for earlier approved plans. Schema 2 includes
Session Manager bootstrap. Schema 1 admits a runner without the bootstrap credential switch.
[Minimal managed instance permissions](https://docs.aws.amazon.com/systems-manager/latest/userguide/getting-started-create-iam-instance-profile.html) · [Session Manager pricing](https://aws.amazon.com/systems-manager/pricing/#Session_Manager)

Render the bootstrap role's minimal node policy offline before launch.
Use the reviewed policy for the exact bootstrap role. Launch only after
approval. The instance starts with the bootstrap profile, private subnet
and outbound TLS from the approved network. Leave the journal detached.
Keep the recovery dispatcher and trigger listener inactive.

```sh
bash scripts/recovery-runner-host.sh bootstrap-policy "$PRIVATE_PLAN" >"$NODE_POLICY_REVIEW"
```

Save the exact instance, root volume, bootstrap profile and caller identity
reads used by the final verifier. Add `associations` from
`ec2 describe-iam-instance-profile-associations`, filtered by the instance
ID, and `connection` from `ssm get-connection-status` for that same ID. Add
`document` from `ssm get-document --document-format JSON` for the approved
account document, using its current default version. Save the unchanged JSON
responses. With the instance connected and the approved shell document read back,
render the separate operator's session policy for that one instance,
document and window. Review and attach only with the approved IAM operator.

```sh
bash scripts/recovery-runner-host.sh session-policy "$PRIVATE_PLAN" \
  "$BOOTSTRAP_READBACK" >"$SESSION_POLICY_REVIEW"
```

Start the session from the direct operator environment using the explicit
approved document name. Keep document changes outside this operator role.
Confirm denial for another instance, an unapproved document, a request
outside the window and implicit use of any unapproved default. Also confirm
that opening an existing data channel requires the approved window, operator
session and target instance. Use the session to verify the signed host kit,
prepare nonsecret host settings and check trust pins. Keep recovery material
and machine private keys in approved volatile custody outside the session.
Preserve the normal account session audit settings and review their cost and
technical prerequisites before use. The agent's trigger has its separate
private SSH route.
[Scope operator sessions](https://docs.aws.amazon.com/systems-manager/latest/userguide/getting-started-restrict-access-quickstart.html) · [Session document controls](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-schema.html)

From the active bootstrap session, disable and mask the installed Systems
Manager Agent service, verify the persistent mask, then stop the service.
From the direct AWS administrator session, revoke the temporary operator
grant and terminate any remaining sessions for the exact instance. Refresh
the AWS readbacks. Add `sessions` from the complete
`ssm describe-sessions --state Active` response filtered to this exact
instance. Require zero sessions and `notconnected` before rendering the
profile switch. Check the actual disconnect before continuing since AWS can
retain the connection after a permission change.
[Agent disconnect behavior](https://docs.aws.amazon.com/systems-manager/latest/userguide/getting-started-create-iam-instance-profile.html)

```sh
bash scripts/recovery-runner-host.sh switch-profile "$PRIVATE_PLAN" \
  "$CLOSED_READBACK" >"$SWITCH_REVIEW"
```

Review the `request` against the approved instance. Under the approved
change, extract and apply this exact request from the direct AWS session.

```sh
jq -e '.request' "$SWITCH_REVIEW" >"$APPROVED_PROFILE_REQUEST"
aws ec2 replace-iam-instance-profile-association --cli-input-json "file://$APPROVED_PROFILE_REQUEST"
```

A fresh readback of the final profile returns `runner_profile_already_active`
without a second request. Then attach the approved journal and run the final host
verification with fresh `associations`, `connection` and `sessions`
readbacks. Admit the recovery worker and trigger only after that succeeds.
[Replace the instance profile](https://docs.aws.amazon.com/cli/latest/reference/ec2/replace-iam-instance-profile-association.html)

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
Keep the provider responses in the private operator directory. Use the
unmodified JSON responses to assemble the common host readback.

```sh
jq -n --slurpfile identity "$IDENTITY_JSON" --slurpfile instances "$INSTANCES_JSON" \
  --slurpfile profile "$PROFILE_JSON" --slurpfile volumes "$VOLUMES_JSON" \
  '{identity:$identity[0],instances:$instances[0],profile:$profile[0],volumes:$volumes[0]}' \
  >"$BASE_HOST_READBACK"
```

For schema 1, use the common host readback as the verifier input.

```sh
bash scripts/recovery-runner-host.sh verify "$PRIVATE_PLAN" "$BASE_HOST_READBACK"
```

For schemas 2 and 3, combine it with the fresh profile association, connection
status and complete active session responses collected after the profile
switch.

```sh
jq --slurpfile associations "$ASSOCIATIONS_JSON" --slurpfile connection "$CONNECTION_JSON" \
  --slurpfile sessions "$SESSIONS_JSON" \
  '. + {associations:$associations[0],connection:$connection[0],sessions:$sessions[0]}' \
  "$BASE_HOST_READBACK" >"$PRIVATE_HOST_READBACK"
```

For schema 2, verify the host and Session Manager readback.

```sh
bash scripts/recovery-runner-host.sh verify "$PRIVATE_PLAN" "$PRIVATE_HOST_READBACK"
```

The verifier checks the account, original launch token and tags or exact
existing instance ID, private interface and security groups, applied metadata
settings, expected profile and role, and both encrypted volumes attached
to that instance in the same Availability Zone. It checks that EC2 will
retain the journal and that it has exactly one attachment. With Session
Manager bootstrap it checks the final profile association and session closure.
The receipt exposes only the verified plan digest.

For schema 3, include the following fresh, complete provider responses under
`network` in the combined private readback. Use the same verified account and
region as the instance readback.

| Readback field    | AWS CLI operation                     | Approved inputs                                                                                   |
|-------------------|---------------------------------------|---------------------------------------------------------------------------------------------------|
| `subnets`         | `ec2 describe-subnets`                | `--subnet-ids` with the runner subnet and NAT subnet IDs                                          |
| `security_groups` | `ec2 describe-security-groups`        | `--group-ids` with the dedicated runner security group ID                                         |
| `route_tables`    | `ec2 describe-route-tables`           | `--route-table-ids` with the runner route table ID                                                |
| `nat_gateways`    | `ec2 describe-nat-gateways`           | `--nat-gateway-ids` with the NAT gateway ID                                                       |
| `prefix_entries`  | `ec2 get-managed-prefix-list-entries` | `--prefix-list-id` and `--target-version` from the plan                                           |
| `prefix_lists`    | `ec2 describe-managed-prefix-lists`   | `--prefix-list-ids` with the approved list ID. Read the current version after collecting entries. |
| `flow_logs`       | `ec2 describe-flow-logs`              | `--flow-log-ids` with the approved flow log ID                                                    |

Place the unmodified provider responses in a single object keyed by the
readback field. Combine it with the instance, volumes, profile and Session
Manager readback for the final verification.

```sh
jq --slurpfile network "$NETWORK_READBACK" '.network=$network[0]' \
  "$PRIVATE_HOST_READBACK" >"$COMPLETE_READBACK"
bash scripts/recovery-runner-host.sh verify "$PRIVATE_PLAN" "$COMPLETE_READBACK"
```

The verifier matches the live ingress and egress rules, the approved IPv4
prefix list and its exact entries, the private route and NAT address, and active
flow-log delivery to the approved destination. A change to a rule, route, or
allowlist requires fresh readback and approval of the changed plan. The
delivery status readback accompanies proof of accepted and rejected traffic in
the approved log destination. [Security group rule fields](https://docs.aws.amazon.com/cli/latest/reference/ec2/describe-security-groups.html) · [VPC Flow Logs statuses](https://docs.aws.amazon.com/cli/latest/reference/ec2/describe-flow-logs.html)

The synthetic fixture exercises both runner paths and rejects mismatched
account, role, network, metadata and disk readbacks, including wider
network rules, an unexpected route, stale prefix versions, failed log delivery
and a stale journal attachment after runner replacement. The AWS CLI accepted
the rendered request in output-skeleton mode in a network-disabled Linux
namespace.

Before granting the agent a short-lived trigger certificate, test the
runner's pinned SSH host key, private route, host firewall rule for both
metadata addresses, and worker-only access to the intended AWS roles.
Record provider inventory and cleanup by exact resource ID in the private
rehearsal record. Keep the reused runner and its dependencies available.
