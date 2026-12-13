def matches($pattern): type=="string" and test($pattern);
def sha256: matches("\\A[a-f0-9]{64}\\z");
def instance_id: matches("\\Ai-[a-f0-9]{17}\\z");
def volume_id: matches("\\Avol-[a-f0-9]{17}\\z");
def device: matches("\\A/dev/(sd|xvd)[a-z][0-9]*\\z");
def valid_plan:
  keys==["account_id","ami_id","attempt","existing_instance_id","generation_sha256",
         "instance_profile_arn","instance_type","journal_device","journal_volume_id","kit_sha256","region","role_arn","root_device",
         "root_gib","schema","security_group_ids","subnet_id"] and .schema==1 and
  (.account_id | matches("\\A[0-9]{12}\\z")) and
  (.ami_id | matches("\\Aami-[a-f0-9]{17}\\z")) and
  (.attempt | matches("\\Adr-[a-z0-9]([a-z0-9-]{0,40}[a-z0-9])?\\z")) and
  (.existing_instance_id | .==null or instance_id) and
  (.generation_sha256 | sha256) and (.kit_sha256 | sha256) and
  (.region | matches("\\A[a-z]{2}-[a-z0-9-]+-[0-9]+\\z")) and
  (.instance_type | matches("\\A[a-z][a-z0-9-]+\\.[a-z0-9]+\\z")) and
  (.root_device | device) and (.journal_device | device) and .root_device!=.journal_device and
  (.journal_volume_id | volume_id) and
  (.root_gib | type=="number" and .==floor and .>0 and .<=65536) and
  (.subnet_id | matches("\\Asubnet-[a-f0-9]{17}\\z")) and
  (.security_group_ids | type=="array" and length>0 and .==unique and
    all(.[]; matches("\\Asg-[a-f0-9]{17}\\z"))) and
  (.account_id as $account |
    (.role_arn | matches("\\Aarn:aws:iam::"+$account+":role/[A-Za-z0-9_+=,.@/-]+\\z")) and
    (.instance_profile_arn | matches("\\Aarn:aws:iam::"+$account+":instance-profile/[A-Za-z0-9_+=,.@/-]+\\z")));

def runner_tags($p):
  [{Key:"RecoveryAttempt",Value:$p.attempt},
   {Key:"RecoveryGeneration",Value:$p.generation_sha256},
   {Key:"RecoveryRunnerKit",Value:$p.kit_sha256}];
def metadata:
  {HttpEndpoint:"enabled",HttpTokens:"required",HttpPutResponseHopLimit:1,
   HttpProtocolIpv6:"disabled",InstanceMetadataTags:"disabled"};
def launch($p; $digest):
  {ImageId:$p.ami_id,InstanceType:$p.instance_type,MinCount:1,MaxCount:1,ClientToken:$digest,
   IamInstanceProfile:{Arn:$p.instance_profile_arn},MetadataOptions:metadata,
   NetworkInterfaces:[{DeviceIndex:0,SubnetId:$p.subnet_id,Groups:$p.security_group_ids,
                       AssociatePublicIpAddress:false,DeleteOnTermination:true}],
   BlockDeviceMappings:[{DeviceName:$p.root_device,Ebs:{DeleteOnTermination:true,Encrypted:true,
                                                        VolumeType:"gp3",VolumeSize:$p.root_gib}}],
   TagSpecifications:[{ResourceType:"instance",Tags:runner_tags($p)},{ResourceType:"volume",Tags:runner_tags($p)}]};

def block_mapping($device; $delete):
  select(.DeviceName==$device and .Ebs.Status=="attached" and .Ebs.DeleteOnTermination==$delete) |
  .Ebs.VolumeId | select(volume_id);
def attached_volume($instance; $id; $device; $delete):
  select(.VolumeId==$id and .Encrypted==true and .State=="in-use" and
    .AvailabilityZone==$instance.Placement.AvailabilityZone and
    (.Attachments | length==1 and (.[0] | .InstanceId==$instance.InstanceId and .Device==$device and
      .State=="attached" and .DeleteOnTermination==$delete)));
def verified_volumes($p; $instance; $response):
  $p.journal_volume_id as $journal |
  ($instance.BlockDeviceMappings |
    select(length==2 and any(.[]; block_mapping($p.journal_device;false)==$journal)) |
    .[] | block_mapping($p.root_device;true) | select(.!=$journal)) as $root |
  $response.Volumes | select(length==2) |
  any(.[]; attached_volume($instance;$root;$p.root_device;true) | .Size==$p.root_gib and .VolumeType=="gp3") and
  any(.[]; attached_volume($instance;$journal;$p.journal_device;false) | .MultiAttachEnabled==false);
def live_instance($p; $digest):
  . as $instance | (metadata + {State:"applied"}) as $required_metadata |
  .State.Name=="running" and .Architecture=="x86_64" and
  (.InstanceId|instance_id) and .InstanceType==$p.instance_type and .ImageId==$p.ami_id and
  (.Placement.AvailabilityZone | matches("\\A"+$p.region+"[a-z]\\z")) and
  (if $p.existing_instance_id==null then .ClientToken==$digest and
      all(runner_tags($p)[]; . as $tag | any($instance.Tags[]; .==$tag))
    else .InstanceId==$p.existing_instance_id end) and
  all($required_metadata | to_entries[]; $instance.MetadataOptions[.key]==.value) and
  .SubnetId==$p.subnet_id and .PublicIpAddress==null and (.PublicDnsName|IN("",null)) and
  (.NetworkInterfaces | length==1 and (.[0] |
    .SubnetId==$p.subnet_id and .Attachment.DeviceIndex==0 and .Attachment.DeleteOnTermination==true and
    .Association==null and (.Ipv6Addresses // [])==[] and
    all(.PrivateIpAddresses[]?; .Association==null) and
    ([.Groups[].GroupId]|sort)==$p.security_group_ids)) and
  .RootDeviceType=="ebs" and .RootDeviceName==$p.root_device;
def verify($p; $digest; $response):
  $response.profile.InstanceProfile as $profile |
  $response.instances.Reservations as $reservations |
  $reservations[0].Instances as $instances |
  ($response.identity.Account==$p.account_id) and
  ($reservations | length==1 and .[0].OwnerId==$p.account_id) and ($instances | length==1) and
  ($profile.Arn==$p.instance_profile_arn and ($profile.InstanceProfileId | matches("\\A[A-Z0-9]+\\z")) and
    [$profile.Roles[].Arn]==[$p.role_arn]) and
  ($instances[0] | live_instance($p; $digest) and
    .IamInstanceProfile=={Arn:$p.instance_profile_arn,Id:$profile.InstanceProfileId} and
    verified_volumes($p; .; $response.volumes));

if ($plan | valid_plan) then
  if $mode=="render" and $plan.existing_instance_id==null then launch($plan; $token)
  elif $mode=="verify" and ($readback|length)==1 and verify($plan; $token; $readback[0]) then
    {status:"runner_host_verified",plan_sha256:$token}
  else error("unverified runner host") end
else error("invalid runner host plan") end
