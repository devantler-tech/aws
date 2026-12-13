#!/usr/bin/env bash
set -euo pipefail
root=$(CDPATH='' cd -- "${BASH_SOURCE[0]%/*}/.." && pwd -P)
temp=$(mktemp -d)
trap 'rm -rf -- "$temp"' EXIT
runner="$root/scripts/recovery-runner-host.sh"
plan="$root/docs/recovery/runner-host-plan.example.json"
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
  "AIPARECOVERYRUNNER" as $profile | ($p.region+"a") as $zone |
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
printf '%s\n' 'Runner host launch and readback checks passed with synthetic provider data.'
