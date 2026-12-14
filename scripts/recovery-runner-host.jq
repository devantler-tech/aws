def matches($pattern): type=="string" and test($pattern);
def sha256: matches("\\A[a-f0-9]{64}\\z");
def instance_id: matches("\\Ai-[a-f0-9]{17}\\z");
def volume_id: matches("\\Avol-[a-f0-9]{17}\\z");
def device: matches("\\A/dev/(sd|xvd)[a-z][0-9]*\\z");
def iam_arn($account; $kind): matches("\\Aarn:aws:iam::"+$account+":"+$kind+"/[A-Za-z0-9_+=,.@/-]+\\z");
def utc: . as $value | type=="string" and (try (fromdateiso8601 | todateiso8601==$value) catch false);
def valid_bootstrap($p):
  keys==["instance_profile_arn","not_after","not_before","operator_role_arn","role_arn","session_document","session_document_version"] and
  (.instance_profile_arn | iam_arn($p.account_id;"instance-profile")) and .instance_profile_arn!=$p.instance_profile_arn and
  (.role_arn | iam_arn($p.account_id;"role")) and (.operator_role_arn | iam_arn($p.account_id;"role")) and
  ([.role_arn,.operator_role_arn,$p.role_arn]|unique|length)==3 and
  (.session_document | matches("\\A[A-Za-z0-9_.-]{3,128}\\z")) and
  (.session_document_version | matches("\\A[1-9][0-9]*\\z")) and
  (.not_before|utc) and (.not_after|utc) and .not_before<.not_after;
def valid_plan:
  ["account_id","ami_id","attempt","existing_instance_id","generation_sha256",
         "instance_profile_arn","instance_type","journal_device","journal_volume_id","kit_sha256","region","role_arn","root_device",
         "root_gib","schema","security_group_ids","subnet_id"] as $fields |
  . as $p |
  ((.schema==1 and keys==$fields) or
    (.schema==2 and keys==($fields+["bootstrap"]|sort) and .existing_instance_id==null and (.bootstrap|valid_bootstrap($p)))) and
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
    (.role_arn | iam_arn($account;"role")) and (.instance_profile_arn | iam_arn($account;"instance-profile")));

def runner_tags($p):
  [{Key:"RecoveryAttempt",Value:$p.attempt},
   {Key:"RecoveryGeneration",Value:$p.generation_sha256},
   {Key:"RecoveryRunnerKit",Value:$p.kit_sha256}];
def metadata:
  {HttpEndpoint:"enabled",HttpTokens:"required",HttpPutResponseHopLimit:1,
   HttpProtocolIpv6:"disabled",InstanceMetadataTags:"disabled"};
def launch($p; $digest):
  {ImageId:$p.ami_id,InstanceType:$p.instance_type,MinCount:1,MaxCount:1,ClientToken:$digest,
   IamInstanceProfile:{Arn:($p.bootstrap.instance_profile_arn // $p.instance_profile_arn)},MetadataOptions:metadata,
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
def verified_root($p; $instance; $volumes):
  ($instance.BlockDeviceMappings | .[] | block_mapping($p.root_device;true) | select(.!=$p.journal_volume_id)) as $root |
  any($volumes[]; attached_volume($instance;$root;$p.root_device;true) | .Size==$p.root_gib and .VolumeType=="gp3");
def verified_volumes($p; $instance; $volumes):
  ($instance.BlockDeviceMappings | length==2 and any(.[]; block_mapping($p.journal_device;false)==$p.journal_volume_id)) and
  ($volumes|length)==2 and verified_root($p;$instance;$volumes) and
  any($volumes[]; attached_volume($instance;$p.journal_volume_id;$p.journal_device;false) | .MultiAttachEnabled==false);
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
def readback_instance($p; $digest; $response):
  select($response.identity.Account==$p.account_id) |
  $response.instances.Reservations |
  select(length==1 and .[0].OwnerId==$p.account_id) | .[0].Instances | select(length==1) |
  .[0] | select(live_instance($p;$digest));
def has_profile($instance; $profile; $arn; $role):
  $profile.Arn==$arn and ($profile.InstanceProfileId | matches("\\A[A-Z0-9]+\\z")) and
  [$profile.Roles[].Arn]==[$role] and $instance.IamInstanceProfile=={Arn:$arn,Id:$profile.InstanceProfileId};
def association($r; $instance):
  $r.associations.IamInstanceProfileAssociations |
  select(length==1) | .[0] |
  select(.State=="associated" and .InstanceId==$instance.InstanceId and
    .IamInstanceProfile==$instance.IamInstanceProfile and (.AssociationId|matches("\\A(?:iip-assoc-[a-f0-9]{17})\\z")));
def session_closed($r; $instance):
  $r.connection=={Target:$instance.InstanceId,Status:"notconnected"} and
  $r.sessions.Sessions==[] and $r.sessions.NextToken==null;
def reviewed_shell_document($p; $document):
  $document | .Name==$p.bootstrap.session_document and .DocumentVersion==$p.bootstrap.session_document_version and
  .DocumentType=="Session" and .Status=="Active" and .DocumentFormat=="JSON" and
  (.Content | fromjson | .schemaVersion=="1.0" and .sessionType=="Standard_Stream");
def bootstrap_policy($p):
  {instance_role_arn:$p.bootstrap.role_arn,
   identity_policy:{Version:"2012-10-17",Statement:[{
     Effect:"Allow",Action:["ssm:UpdateInstanceInformation","ssmmessages:CreateControlChannel",
       "ssmmessages:CreateDataChannel","ssmmessages:OpenControlChannel","ssmmessages:OpenDataChannel"],Resource:"*",
     Condition:{StringEquals:{"aws:RequestedRegion":$p.region}}
   }]}};
def session_policy($p; $instance):
  "arn:aws:ssm:\($p.region):\($p.account_id)" as $ssm |
  {operator_role_arn:$p.bootstrap.operator_role_arn,
   identity_policy:{Version:"2012-10-17",Statement:[{
     Effect:"Allow",Action:"ssm:StartSession",
     Resource:["arn:aws:ec2:\($p.region):\($p.account_id):instance/\($instance.InstanceId)",
       "\($ssm):document/\($p.bootstrap.session_document)"],
     Condition:{BoolIfExists:{"ssm:SessionDocumentAccessCheck":"true"},
       DateGreaterThanEquals:{"aws:CurrentTime":$p.bootstrap.not_before},DateLessThan:{"aws:CurrentTime":$p.bootstrap.not_after}}
   },{
     Effect:"Allow",Action:"ssmmessages:OpenDataChannel",Resource:"\($ssm):session/*",
     Condition:{StringEquals:{"ssm:resourceTag/aws:ssmmessages:session-id":"${aws:userid}"},
       DateLessThan:{"aws:CurrentTime":$p.bootstrap.not_after}}
   },{
     Effect:"Allow",Action:"ssm:TerminateSession",Resource:"\($ssm):session/*",
     Condition:{StringEquals:{"ssm:resourceTag/aws:ssmmessages:session-id":"${aws:userid}",
       "ssm:resourceTag/aws:ssmmessages:target-id":$instance.InstanceId}}
   }]}};

def readback_action($p; $digest; $response):
  readback_instance($p;$digest;$response) as $instance |
  $response.profile.InstanceProfile as $profile |
  has_profile($instance;$profile;$p.instance_profile_arn;$p.role_arn) as $runner_profile |
  $response.volumes.Volumes as $volumes |
  if $mode=="verify" then
    select($runner_profile and verified_volumes($p;$instance;$volumes)) |
    select($p.schema==1 or (session_closed($response;$instance) and (association($response;$instance)!=null))) |
    {status:"runner_host_verified",plan_sha256:$digest}
  elif $p.schema==2 then
    association($response;$instance) as $association |
    (($instance.BlockDeviceMappings|length)==1 and ($volumes|length)==1 and verified_root($p;$instance;$volumes)) as $root_only |
    has_profile($instance;$profile;$p.bootstrap.instance_profile_arn;$p.bootstrap.role_arn) as $staging_profile |
    if $mode=="session-policy" and $staging_profile and $root_only and
       $response.connection=={Target:$instance.InstanceId,Status:"connected"} and
       reviewed_shell_document($p;$response.document) then session_policy($p;$instance)
    elif $mode=="switch-profile" and session_closed($response;$instance) then
      if $runner_profile and ($root_only or verified_volumes($p;$instance;$volumes)) then
        {status:"runner_profile_already_active",plan_sha256:$digest}
      elif $staging_profile and $root_only then
        {status:"runner_profile_switch_ready",plan_sha256:$digest,
         request:{AssociationId:$association.AssociationId,IamInstanceProfile:{Arn:$p.instance_profile_arn}}}
      else error("unexpected role") end
    else error("unverified bootstrap stage") end
  else error("unverified runner host") end;

if ($plan | valid_plan) then
  if $mode=="render" and $plan.existing_instance_id==null then launch($plan; $token)
  elif $mode=="bootstrap-policy" and $plan.schema==2 then bootstrap_policy($plan)
  elif ($mode|IN("verify","session-policy","switch-profile")) and ($readback|length)==1 then
    readback_action($plan;$token;$readback[0])
  else error("unverified runner host") end
else error("invalid runner host plan") end
