#!/usr/bin/env bash
set -euo pipefail
root=$(CDPATH='' cd -- "${BASH_SOURCE[0]%/*}/.." && pwd -P)
temp=$(mktemp -d)
trap 'rm -rf -- "$temp"' EXIT
runner="$root/scripts/recovery-runner-host.sh"
network_plan="$root/docs/recovery/runner-host-plan.example.json"
plan="$temp/legacy-plan.json"
jq '.schema=1 | del(.bootstrap,.network)' "$network_plan" >"$plan"
request="$temp/request.json"
bash "$runner" render "$plan" >"$request"
jq -S . "$plan" >"$temp/sorted-plan.json"
cmp -s "$request" <(bash "$runner" render "$temp/sorted-plan.json")
jq -e --slurpfile p "$plan" '
  $p[0] as $p |
  .ImageId==$p.ami_id and .InstanceType==$p.instance_type and .MinCount==1 and .MaxCount==1 and
  (.ClientToken|test("^[a-f0-9]{64}$")) and
  .IamInstanceProfile=={Arn:$p.instance_profile_arn} and
  .MetadataOptions=={HttpTokens:"required",HttpEndpoint:"enabled",HttpPutResponseHopLimit:1,
                      HttpProtocolIpv6:"disabled",InstanceMetadataTags:"disabled"} and
  .NetworkInterfaces==[{DeviceIndex:0,SubnetId:$p.subnet_id,Groups:$p.security_group_ids,
                        AssociatePublicIpAddress:false,DeleteOnTermination:true}] and
  .BlockDeviceMappings==[{DeviceName:$p.root_device,Ebs:{DeleteOnTermination:true,Encrypted:true,
                                                        VolumeType:"gp3",VolumeSize:$p.root_gib}}] and
  (.TagSpecifications|map(.ResourceType))==["instance","volume"] and
  .TagSpecifications[0].Tags==.TagSpecifications[1].Tags and
  (has("KeyName") or has("UserData") or has("LaunchTemplate") or has("DryRun")|not)
' "$request" >/dev/null
token=$(jq -er '.ClientToken' "$request")
jq '.attempt="dr-another-window"' "$plan" >"$temp/next-plan.json"
[[ $(bash "$runner" render "$temp/next-plan.json" | jq -er '.ClientToken') != "$token" ]]

refuses() {
  if bash "$runner" "$@" >"$temp/result" 2>"$temp/verdict"; then exit 1; fi
  [[ ! -s "$temp/result" ]]
  grep -Fxq RECOVERY_RUNNER_HOST=REFUSED "$temp/verdict"
}
for patch in '.extra="unsafe"' '.role_arn|="arn:aws:iam::111122223334:role/invalid"' \
  '.security_group_ids+=.security_group_ids' '.root_gib=0' '.journal_device=.root_device' \
  '.journal_volume_id="vol-unknown"'; do
  jq "$patch" "$plan" >"$temp/bad-plan.json"
  refuses render "$temp/bad-plan.json"
done

jq -nc --slurpfile p "$plan" --slurpfile r "$request" '
  $p[0] as $p | $r[0] as $r |
  "i-0123456789abcdef0" as $instance | "vol-0123456789abcdef0" as $volume |
  ("AIPA"+("0"*17)) as $profile | ($p.region+"a") as $zone |
  {identity:{Account:$p.account_id},
   profile:{InstanceProfile:{Arn:$p.instance_profile_arn,InstanceProfileId:$profile,Roles:[{Arn:$p.role_arn}]}},
   instances:{Reservations:[{OwnerId:$p.account_id,Instances:[{
     InstanceId:$instance,State:{Name:"running"},ImageId:$p.ami_id,Architecture:"x86_64",InstanceType:$p.instance_type,
     Placement:{AvailabilityZone:$zone},SubnetId:$p.subnet_id,ClientToken:$r.ClientToken,
     Tags:$r.TagSpecifications[0].Tags,IamInstanceProfile:{Arn:$p.instance_profile_arn,Id:$profile},
     MetadataOptions:($r.MetadataOptions + {State:"applied",HttpProtocolIpv4:"enabled"}),
     NetworkInterfaces:[{SubnetId:$p.subnet_id,Attachment:{DeviceIndex:0,DeleteOnTermination:true},
                         Ipv6Addresses:[],Groups:($p.security_group_ids|map({GroupId:.}))}],
     RootDeviceType:"ebs",RootDeviceName:$p.root_device,
     BlockDeviceMappings:[{DeviceName:$p.root_device,Ebs:{VolumeId:$volume,Status:"attached",DeleteOnTermination:true}},
       {DeviceName:$p.journal_device,Ebs:{VolumeId:$p.journal_volume_id,Status:"attached",DeleteOnTermination:false}}]
   }]}]},
   volumes:{Volumes:[{VolumeId:$volume,Encrypted:true,Size:$p.root_gib,VolumeType:"gp3",State:"in-use",
     AvailabilityZone:$zone,Attachments:[{InstanceId:$instance,Device:$p.root_device,State:"attached",DeleteOnTermination:true}]},
    {VolumeId:$p.journal_volume_id,Encrypted:true,State:"in-use",AvailabilityZone:$zone,MultiAttachEnabled:false,
     Attachments:[{InstanceId:$instance,Device:$p.journal_device,State:"attached",DeleteOnTermination:false}]}]}}
' >"$temp/readback.json"
expected=$(jq -ncS --arg token "$token" '{plan_sha256:$token,status:"runner_host_verified"}')
[[ $(bash "$runner" verify "$plan" "$temp/readback.json") == "$expected" ]]

for patch in '.identity.Account="111122223334"' '.profile.InstanceProfile.Roles[0].Arn+="x"' \
  '.volumes.Volumes[0].Encrypted=false' '.volumes.Volumes[0].Attachments[0].InstanceId="i-2123456789abcdef0"' \
  '.volumes.Volumes |= .[:1]' '.volumes.Volumes[1].MultiAttachEnabled=true' '.volumes.Volumes[1].Encrypted=false' \
  '.volumes.Volumes[1].AvailabilityZone="eu-central-1b"' '.volumes.Volumes[1].Attachments[0].DeleteOnTermination=true' \
  '.volumes.Volumes[1].Attachments+=.volumes.Volumes[1].Attachments' '.volumes.Volumes[1].VolumeId="vol-2123456789abcdef0"' \
  '.instances.Reservations[0].Instances[0].BlockDeviceMappings[1].Ebs.DeleteOnTermination=true' \
  '.instances.Reservations[0].Instances[0].IamInstanceProfile.Id+="X"' \
  '.instances.Reservations[0].Instances[0].Architecture="arm64"' \
  '.instances.Reservations[0].Instances[0].Placement.AvailabilityZone="eu-west-1a"' \
  '.instances.Reservations[0].Instances[0].NetworkInterfaces[0].Groups[0].GroupId="sg-2123456789abcdef0"' \
  '.instances.Reservations[0].Instances[0].NetworkInterfaces[0].Association={PublicIp:"203.0.113.1"}' \
  '.instances.Reservations[0].Instances[0].NetworkInterfaces[0].Ipv6Addresses=[{Ipv6Address:"2001:db8::1"}]' \
  '.instances.Reservations[0].Instances[0].MetadataOptions.HttpTokens="optional"' \
  '.instances.Reservations[0].Instances[0].MetadataOptions.HttpPutResponseHopLimit=2' \
  '.instances.Reservations[0].Instances[0].MetadataOptions.State="pending"' \
  '.instances.Reservations[0].Instances[0].ClientToken+="x"' \
  '.instances.Reservations[0].Instances[0].Tags[1].Value+="x"'; do
  jq "$patch" "$temp/readback.json" >"$temp/bad-readback.json"
  refuses verify "$plan" "$temp/bad-readback.json"
done

jq '.existing_instance_id="i-0123456789abcdef0"' "$plan" >"$temp/existing-plan.json"
jq 'del(.instances.Reservations[0].Instances[0]|.ClientToken,.Tags)' "$temp/readback.json" >"$temp/existing-readback.json"
refuses render "$temp/existing-plan.json"
refuses verify "$plan" "$temp/existing-readback.json"
bash "$runner" verify "$temp/existing-plan.json" "$temp/existing-readback.json" |
  jq -e --arg initial "$token" '.status=="runner_host_verified" and .plan_sha256!=$initial' >/dev/null

# The retained volume can be admitted on a separately approved replacement,
# and its old attachment can never establish ownership of the new runner.
jq '.existing_instance_id="i-1123456789abcdef0"' "$plan" >"$temp/existing-plan.json"
jq '(.instances.Reservations[0].Instances[0].InstanceId,.volumes.Volumes[0].Attachments[0].InstanceId,
    .volumes.Volumes[1].Attachments[0].InstanceId)="i-1123456789abcdef0"' \
  "$temp/existing-readback.json" >"$temp/replaced-readback.json"
bash "$runner" verify "$temp/existing-plan.json" "$temp/replaced-readback.json" |
  jq -e '.status=="runner_host_verified"' >/dev/null
jq '.volumes.Volumes[1].Attachments[0].InstanceId="i-0123456789abcdef0"' \
  "$temp/replaced-readback.json" >"$temp/stale-attachment.json"
refuses verify "$temp/existing-plan.json" "$temp/stale-attachment.json"
refuses verify "$temp/existing-plan.json" "$temp/existing-readback.json"

jq '.schema=2 | del(.network)' "$network_plan" >"$temp/bootstrap-plan.json"
bootstrap_plan="$temp/bootstrap-plan.json"
bootstrap_request="$temp/bootstrap-request.json"
bash "$runner" render "$bootstrap_plan" >"$bootstrap_request"
jq -e --slurpfile p "$bootstrap_plan" --slurpfile r "$request" '
  .ClientToken!=$r[0].ClientToken and .IamInstanceProfile=={Arn:$p[0].bootstrap.instance_profile_arn} and
  (del(.ClientToken,.IamInstanceProfile)==($r[0]|del(.ClientToken,.IamInstanceProfile)))
' "$bootstrap_request" >/dev/null
bash "$runner" bootstrap-policy "$bootstrap_plan" | jq -e --slurpfile p "$bootstrap_plan" '
  .instance_role_arn==$p[0].bootstrap.role_arn and .identity_policy.Statement==[{
    Effect:"Allow",Action:["ssm:UpdateInstanceInformation","ssmmessages:CreateControlChannel",
      "ssmmessages:CreateDataChannel","ssmmessages:OpenControlChannel","ssmmessages:OpenDataChannel"],Resource:"*",
    Condition:{StringEquals:{"aws:RequestedRegion":$p[0].region}}
  }]' >/dev/null
refuses bootstrap-policy "$plan"
for patch in '.bootstrap.role_arn=.role_arn' '.bootstrap.operator_role_arn=.bootstrap.role_arn' \
  '.bootstrap.instance_profile_arn=.instance_profile_arn' '.bootstrap.session_document="*"' \
  '.bootstrap.not_after=.bootstrap.not_before' '.bootstrap.not_before="2026-02-31T03:00:00Z"' \
  '.existing_instance_id="i-0123456789abcdef0"'; do
  jq "$patch" "$bootstrap_plan" >"$temp/bad-plan.json"
  refuses render "$temp/bad-plan.json"
done

jq --slurpfile p "$bootstrap_plan" --slurpfile r "$bootstrap_request" '
  $p[0].bootstrap as $b | $r[0] as $r |
  (.instances.Reservations[0].Instances[0]) |=
    (.ClientToken=$r.ClientToken | .IamInstanceProfile={Arn:$b.instance_profile_arn,Id:"AIPA00000000000000001"} |
      .BlockDeviceMappings|=.[:1]) |
  .instances.Reservations[0].Instances[0] as $i |
  .profile.InstanceProfile={Arn:$i.IamInstanceProfile.Arn,InstanceProfileId:$i.IamInstanceProfile.Id,Roles:[{Arn:$b.role_arn}]} |
  .volumes.Volumes|=.[:1] |
  .associations.IamInstanceProfileAssociations=[{InstanceId:$i.InstanceId,State:"associated",
    AssociationId:"iip-assoc-0123456789abcdef0",IamInstanceProfile:$i.IamInstanceProfile}] |
  .document={Name:$b.session_document,DocumentVersion:$b.session_document_version,DocumentType:"Session",
    Status:"Active",DocumentFormat:"JSON",Content:({schemaVersion:"1.0",sessionType:"Standard_Stream",inputs:{}}|tojson)} |
  .connection={Target:$i.InstanceId,Status:"connected"}
' "$temp/readback.json" >"$temp/bootstrap-readback.json"
bootstrap_readback="$temp/bootstrap-readback.json"
bash "$runner" session-policy "$bootstrap_plan" "$bootstrap_readback" | jq -e --slurpfile p "$bootstrap_plan" '
  $p[0].bootstrap as $b | .operator_role_arn==$b.operator_role_arn and
  (.identity_policy.Statement[0] | .Action=="ssm:StartSession" and .Resource==[
    "arn:aws:ec2:eu-central-1:111122223333:instance/i-0123456789abcdef0",
    "arn:aws:ssm:eu-central-1:111122223333:document/RecoveryBootstrap"] and
    .Condition.BoolIfExists["ssm:SessionDocumentAccessCheck"]=="true" and
    .Condition.DateGreaterThanEquals["aws:CurrentTime"]==$b.not_before and .Condition.DateLessThan["aws:CurrentTime"]==$b.not_after) and
  (.identity_policy.Statement[1] | .Action=="ssmmessages:OpenDataChannel" and
    .Resource=="arn:aws:ssm:eu-central-1:111122223333:session/*" and .Condition=={
      StringEquals:{"ssm:resourceTag/aws:ssmmessages:session-id":"${aws:userid}",
        "ssm:resourceTag/aws:ssmmessages:target-id":"i-0123456789abcdef0"},
      DateGreaterThanEquals:{"aws:CurrentTime":$b.not_before},DateLessThan:{"aws:CurrentTime":$b.not_after}}) and
  (.identity_policy.Statement[2] | .Action=="ssm:TerminateSession" and
    .Condition.StringEquals=={"ssm:resourceTag/aws:ssmmessages:session-id":"${aws:userid}",
      "ssm:resourceTag/aws:ssmmessages:target-id":"i-0123456789abcdef0"})
' >/dev/null
refuses switch-profile "$bootstrap_plan" "$bootstrap_readback"
refuses verify "$bootstrap_plan" "$bootstrap_readback"
for patch in '.associations=null' '.connection.Target="i-1123456789abcdef0"' \
  '.document.DocumentVersion="2"' '.document.Content|=(fromjson|.sessionType="Port"|tojson)' \
  '.profile.InstanceProfile.Roles[0].Arn="arn:aws:iam::111122223333:role/recovery-fixture"' \
  '.instances.Reservations[0].Instances[0].ClientToken+="x"'; do
  jq "$patch" "$bootstrap_readback" >"$temp/bad-readback.json"
  refuses session-policy "$bootstrap_plan" "$temp/bad-readback.json"
done

jq '.connection.Status="notconnected" | .sessions={Sessions:[]}' "$bootstrap_readback" >"$temp/closed-readback.json"
bash "$runner" switch-profile "$bootstrap_plan" "$temp/closed-readback.json" | jq -e --slurpfile p "$bootstrap_plan" '
  .status=="runner_profile_switch_ready" and .request=={AssociationId:"iip-assoc-0123456789abcdef0",
    IamInstanceProfile:{Arn:$p[0].instance_profile_arn}}' >/dev/null
refuses session-policy "$bootstrap_plan" "$temp/closed-readback.json"
for patch in '.sessions.Sessions=[{SessionId:"operator-active"}]' '.sessions.NextToken="unfinished-readback"' \
  '.associations.IamInstanceProfileAssociations[0].State="associating"' \
  '.associations.IamInstanceProfileAssociations[0].InstanceId="i-1123456789abcdef0"' \
  '.associations.IamInstanceProfileAssociations[0].IamInstanceProfile.Id="AIPA00000000000000002"'; do
  jq "$patch" "$temp/closed-readback.json" >"$temp/bad-readback.json"
  refuses switch-profile "$bootstrap_plan" "$temp/bad-readback.json"
done

jq --slurpfile good "$temp/readback.json" '
  .profile=$good[0].profile |
  .instances.Reservations[0].Instances[0].IamInstanceProfile=$good[0].instances.Reservations[0].Instances[0].IamInstanceProfile |
  .associations.IamInstanceProfileAssociations[0].IamInstanceProfile=.instances.Reservations[0].Instances[0].IamInstanceProfile
' "$temp/closed-readback.json" >"$temp/switched-readback.json"
bash "$runner" switch-profile "$bootstrap_plan" "$temp/switched-readback.json" |
  jq -e '.status=="runner_profile_already_active" and (has("request")|not)' >/dev/null
refuses verify "$bootstrap_plan" "$temp/switched-readback.json"
jq --slurpfile good "$temp/readback.json" '
  .volumes=$good[0].volumes |
  .instances.Reservations[0].Instances[0].BlockDeviceMappings=$good[0].instances.Reservations[0].Instances[0].BlockDeviceMappings
' "$temp/switched-readback.json" >"$temp/admitted-readback.json"
bash "$runner" verify "$bootstrap_plan" "$temp/admitted-readback.json" | jq -e '.status=="runner_host_verified"' >/dev/null
bash "$runner" switch-profile "$bootstrap_plan" "$temp/admitted-readback.json" |
  jq -e '.status=="runner_profile_already_active" and (has("request")|not)' >/dev/null
for patch in '.connection.Status="connected"' 'del(.associations)' 'del(.connection)' 'del(.sessions)'; do
  jq "$patch" "$temp/admitted-readback.json" >"$temp/bad-readback.json"
  refuses verify "$bootstrap_plan" "$temp/bad-readback.json"
done

network_request="$temp/network-request.json"
bash "$runner" render "$network_plan" >"$network_request"
jq -e --slurpfile legacy "$bootstrap_request" '
  .ClientToken!=$legacy[0].ClientToken and
  (del(.ClientToken)==($legacy[0]|del(.ClientToken)))
' "$network_request" >/dev/null
network_token=$(jq -er .ClientToken "$network_request")
jq --arg token "$network_token" --slurpfile p "$network_plan" '
  $p[0] as $p | $p.network as $n |
  (.instances.Reservations[0].Instances[0]) |= (.ClientToken=$token | .VpcId=$n.vpc_id |
    .NetworkInterfaces[0].VpcId=$n.vpc_id) |
  .instances.Reservations[0].Instances[0].Placement.AvailabilityZone as $zone |
  .network={
    subnets:{Subnets:([$p.subnet_id,$n.nat_subnet_id]|map({SubnetId:.,VpcId:$n.vpc_id,OwnerId:$p.account_id,
      AvailabilityZone:$zone,State:"available",MapPublicIpOnLaunch:false,AssignIpv6AddressOnCreation:false}))},
    security_groups:{SecurityGroups:[{GroupId:$p.security_group_ids[0],VpcId:$n.vpc_id,OwnerId:$p.account_id,
      IpPermissions:[],IpPermissionsEgress:[
        {IpProtocol:"udp",FromPort:$n.wireguard_port,ToPort:$n.wireguard_port,IpRanges:[{CidrIp:$n.wireguard_peer_cidr}]},
        {IpProtocol:"tcp",FromPort:443,ToPort:443,PrefixListIds:[{PrefixListId:$n.https_prefix_list_id}]}]}]},
    route_tables:{RouteTables:[{RouteTableId:$n.route_table_id,VpcId:$n.vpc_id,OwnerId:$p.account_id,
      Associations:[{SubnetId:$p.subnet_id,Main:false,AssociationState:{State:"associated"}}],Routes:[
        {DestinationCidrBlock:$n.vpc_cidr,GatewayId:"local",State:"active",Origin:"CreateRouteTable"},
        {DestinationCidrBlock:"0.0.0.0/0",NatGatewayId:$n.nat_gateway_id,State:"active",Origin:"CreateRoute"}]}]},
    nat_gateways:{NatGateways:[{NatGatewayId:$n.nat_gateway_id,VpcId:$n.vpc_id,SubnetId:$n.nat_subnet_id,
      ConnectivityType:"public",State:"available",NatGatewayAddresses:[{PublicIp:$n.nat_public_ipv4,IsPrimary:true,Status:"succeeded"}]}]},
    prefix_lists:{PrefixLists:[{PrefixListId:$n.https_prefix_list_id,OwnerId:$p.account_id,AddressFamily:"IPv4",
      Version:$n.https_prefix_list_version,MaxEntries:$n.https_prefix_list_max_entries,State:"create-complete"}]},
    prefix_entries:{Entries:($n.https_ipv4_cidrs|map({Cidr:.}))},
    flow_logs:{FlowLogs:[{FlowLogId:$n.flow_log_id,ResourceId:$n.vpc_id,FlowLogStatus:"ACTIVE",DeliverLogsStatus:"SUCCESS",
      TrafficType:"ALL",LogDestinationType:"cloud-watch-logs",LogGroupName:$n.log_group,DeliverLogsPermissionArn:$n.flow_log_role_arn}]}
  }
' "$temp/admitted-readback.json" >"$temp/network-readback.json"
bash "$runner" verify "$network_plan" "$temp/network-readback.json" |
  jq -e --arg token "$network_token" '.=={status:"runner_host_verified",plan_sha256:$token}' >/dev/null
bash "$runner" bootstrap-policy "$network_plan" >/dev/null
jq --arg token "$network_token" '.instances.Reservations[0].Instances[0].ClientToken=$token' \
  "$bootstrap_readback" >"$temp/network-bootstrap-readback.json"
bash "$runner" session-policy "$network_plan" "$temp/network-bootstrap-readback.json" |
  jq -e '.operator_role_arn=="arn:aws:iam::111122223333:role/recovery-operator"' >/dev/null
bash "$runner" switch-profile "$network_plan" "$temp/network-readback.json" |
  jq -e --arg token "$network_token" '.status=="runner_profile_already_active" and .plan_sha256==$token' >/dev/null
for patch in '.network.https_ipv4_cidrs=["0.0.0.0/0"]' '.network.wireguard_peer_cidr="198.51.100.1/24"' \
  '.network.https_ipv4_cidrs=["203.0.113.300/32"]' '.network.https_prefix_list_version=0' \
  '.network.nat_subnet_id=.subnet_id' '.network.nat_public_ipv4="192.0.02.1"' \
  '.network.flow_log_role_arn="arn:aws:iam::111122223334:role/other"' \
  '.security_group_ids+=["sg-1123456789abcdef0"]'; do
  jq "$patch" "$network_plan" >"$temp/bad-plan.json"
  refuses render "$temp/bad-plan.json"
done
for patch in 'del(.network)' '.network.subnets.Subnets[0].MapPublicIpOnLaunch=true' \
  '.network.subnets.Subnets[1].AvailabilityZone="eu-central-1b"' \
  '.instances.Reservations[0].Instances[0].NetworkInterfaces[0].VpcId="vpc-1123456789abcdef0"' \
  '.network.security_groups.SecurityGroups[0].IpPermissions=[{IpProtocol:"tcp",FromPort:22,ToPort:22}]' \
  '.network.security_groups.SecurityGroups[0].IpPermissionsEgress[1].IpRanges=[{CidrIp:"0.0.0.0/0"}]' \
  '.network.security_groups.SecurityGroups[0].IpPermissionsEgress[0].ToPort+=1' \
  '.network.route_tables.RouteTables[0].Associations[0].State="disassociated" | del(.network.route_tables.RouteTables[0].Associations[0].AssociationState)' \
  '.network.route_tables.RouteTables[0].Routes[1].NatGatewayId="nat-1123456789abcdef0"' \
  '.network.route_tables.RouteTables[0].Routes[1].State="blackhole"' \
  '.network.route_tables.RouteTables[0].Routes+=[{State:"active",DestinationIpv6CidrBlock:"::/0",GatewayId:"igw-0123456789abcdef0"}]' \
  '.network.nat_gateways.NatGateways[0].NatGatewayAddresses[0].PublicIp="192.0.2.2"' \
  '.network.prefix_lists.PrefixLists[0].Version+=1' '.network.prefix_lists.PrefixLists[0].MaxEntries+=1' \
  '.network.prefix_entries.Entries+=[{Cidr:"0.0.0.0/0"}]' '.network.prefix_entries.NextToken="incomplete"' \
  '.network.flow_logs.FlowLogs[0].DeliverLogsStatus="FAILED"' '.network.flow_logs.FlowLogs[0].LogGroupName="/unapproved"'; do
  jq "$patch" "$temp/network-readback.json" >"$temp/bad-readback.json"
  refuses verify "$network_plan" "$temp/bad-readback.json"
done
printf '%s\n' 'Runner host launch and readback checks passed with synthetic provider data.'
if [[ $(uname -s) == Linux && $(id -u) != 0 ]]; then
  bash "$root/scripts/test-recovery-operator-session.sh"
fi
