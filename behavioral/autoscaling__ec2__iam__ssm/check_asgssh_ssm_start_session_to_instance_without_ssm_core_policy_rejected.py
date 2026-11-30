"""asgssh-ssm-start-session-to-instance-without-ssm-core-policy-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asgssh-ssm-start-session-to-instance-without-ssm-core-policy-rejected"
GROUP = "permission-chain"
SERVICES = ["autoscaling", "ec2", "iam", "ssm"]

_SCALE_DEADLINE_S = 480.0
_ASG_DRAIN_DEADLINE_S = 480.0
_REGISTER_DEADLINE_S = 480.0


@tags("axis:rejection", "concern:e2e", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Of two identical ASG instances, the one whose role has AmazonSSMManagedInstanceCore registers
    Online and accepts StartSession; only after that barrier is the other asserted unregistered and
    refused with TargetNotConnected, so the absence is not just "not yet"."""
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")
    est = _public_estate(ctx, ec2)  # a public address and no ingress: the SSM agent dials out
    ami = _al2023_ami(ec2)
    groups = {}
    for label, core in (("control", True), ("bare", False)):
        profile = _profile(ctx, iam, _role(ctx, iam, ssm_core=core))
        lt_id = _launch_template(ctx, ec2, _instance_data(ami, est["subnet"], est["sg"],
                                                          profile=profile, public=True))
        groups[label] = _asg(ctx, asg, lt_id, est["subnet"])
    for name in groups.values():
        _scale(asg, name, 1)
    ids = {label: _in_service(asg, name, 1) for label, name in groups.items()}
    assert [len(v) for v in ids.values()] == [1, 1], f"each group should hold one instance: {ids!r}"
    control, bare = ids["control"][0], ids["bare"][0]

    ping = _poll(lambda: _ssm_ping(ssm, [control, bare]), lambda p: p.get(control) == "Online",
                 timeout_s=_REGISTER_DEADLINE_S, interval_s=10.0,
                 description=f"the control instance {control} Online in SSM")
    session = ssm.start_session(Target=control)
    open_sessions = {session["SessionId"]}

    def _end_open() -> None:
        """End the session unless the check already did (a second TerminateSession is refused)."""
        for sid in sorted(open_sessions):
            ssm.terminate_session(SessionId=sid)
            open_sessions.discard(sid)

    ctx.on_cleanup(lambda: _teardown(_end_open, f"session {session['SessionId']}"))
    assert session.get("SessionId") and session.get("TokenValue"), (
        f"StartSession on the registered control should open a session; got {sorted(session)!r}")
    ended = ssm.terminate_session(SessionId=session["SessionId"])
    open_sessions.discard(session["SessionId"])
    assert ended["SessionId"] == session["SessionId"], f"TerminateSession answered {ended!r}"

    # The barrier has passed: the control registered and served a session. Now the absence.
    window_end = time.monotonic() + 30.0
    while True:  # every read in the 30 s window after the barrier lacks the bare instance
        ping = _ssm_ping(ssm, [control, bare])
        assert bare not in ping, (
            f"the instance whose role lacks the SSM core policy must not register; SSM reports "
            f"{ping!r}")
        if time.monotonic() > window_end:
            break
        time.sleep(2)
    refused = _error(lambda: ssm.start_session(Target=bare))
    expected = ("TargetNotConnected", f"{bare} is not connected.")
    assert refused == expected, (
        f"StartSession on the unregistered instance {bare} must be refused with {expected!r}; "
        f"got {refused!r}")

# ===== helpers =====
def _poll(probe, predicate, *, timeout_s: float, interval_s: float = 3.0,
          description: str = "condition"):
    """Poll probe() until predicate(result); return the result, or fail naming the last one."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last: {last!r}")
        time.sleep(interval_s)


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error code")


def _tagspec(resource_type: str, name: str) -> list[dict]:
    """Tag at CREATE, in the same call, so an id-only EC2 resource stays identifiable by tag."""
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": "asgssh"}, {"Key": "Name", "Value": name}]}]


def _teardown(fn, what: str, *, timeout_s: float = 180.0) -> None:
    """Run one delete for on_cleanup: retry a dependency that is still draining.

    A NotFound counts as done. Anything else, or a dependency that never drains, raises.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code or code == "NoSuchEntity":
                return
            retryable = code in ("DependencyViolation", "InvalidNetworkInterface.InUse",
                                 "DeleteConflict", "ResourceInUse", "ScalingActivityInProgress")
            if not retryable or time.monotonic() > deadline:
                raise RuntimeError(f"{what}: {code}: {exc}") from exc
        time.sleep(5.0)


def _vpc(ctx, ec2, cidr: str) -> str:
    """A tagged VPC of our own, deleted last (every child registers its cleanup after this one)."""
    name = ctx.unique_name("sim2real-asgssh-vpc-")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tagspec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))
    return vpc


def _usable_az(ec2, instance_type: str = "t3.micro") -> str:
    """An available AZ that offers the instance type — never a literal, never left to chance."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available AZ offers {instance_type!r}; offerings were {sorted(offered)!r}"
    return usable[0]


def _subnet(ctx, ec2, vpc: str, cidr: str, az: str) -> str:
    name = ctx.unique_name("sim2real-asgssh-subnet-")
    sid = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az,
                            TagSpecifications=_tagspec("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_subnet(SubnetId=sid), f"subnet {sid}"))
    return sid


def _sg(ctx, ec2, vpc: str, ssh_from: str | None = None) -> str:
    """A security group with no ingress, or with tcp/22 from `ssh_from` only (never 0.0.0.0/0)."""
    name = ctx.unique_name("sim2real-asgssh-sg-")
    sg = ec2.create_security_group(VpcId=vpc, GroupName=name, Description="sim2real asgssh",
                                   TagSpecifications=_tagspec("security-group", name))["GroupId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_security_group(GroupId=sg),
                                     f"security group {sg}"))
    if ssh_from:
        ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
            "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
            "IpRanges": [{"CidrIp": ssh_from}]}])
    return sg


def _al2023_ami(ec2) -> str:
    """The newest Amazon-owned AL2023 x86_64 AMI in this region (what CDK's latestAmazonLinux2023
    resolves to), found by describe_images rather than pinned: AMI ids are per region and age
    out."""
    images = ec2.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
        {"Name": "state", "Values": ["available"]},
        {"Name": "architecture", "Values": ["x86_64"]}])["Images"]
    assert images, "describe_images found no Amazon-owned AL2023 x86_64 AMI in this region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _launch_template(ctx, ec2, data: dict) -> str:
    name = ctx.unique_name("sim2real-asgssh-lt-")
    lt_id = ec2.create_launch_template(
        LaunchTemplateName=name, LaunchTemplateData=data,
        TagSpecifications=_tagspec("launch-template", name))["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                                     f"launch template {lt_id}"))
    return lt_id


def _instance_data(ami: str, subnet: str, sg: str, *, profile: str | None = None,
                   public: bool = False) -> dict:
    """Launch template data: t3.micro, IMDSv2, ONE interface in `subnet`, NO key."""
    nic = {"DeviceIndex": 0, "SubnetId": subnet, "Groups": [sg], "DeleteOnTermination": True}
    if public:
        nic["AssociatePublicIpAddress"] = True
    data = {"InstanceType": "t3.micro", "ImageId": ami,
            "MetadataOptions": {"HttpTokens": "required", "HttpPutResponseHopLimit": 2,
                                "HttpEndpoint": "enabled"},
            "NetworkInterfaces": [nic],
            "TagSpecifications": [{"ResourceType": "instance", "Tags": [
                {"Key": "sim2real", "Value": "asgssh"}, {"Key": "InstanceGroupName",
                                                         "Value": "quartzgroup1"}]}]}
    if profile:
        data["IamInstanceProfile"] = {"Name": profile}
    return data


def _asg(ctx, asg, lt_id: str, subnet: str, *, version: str = "1", desired: int = 0,
         max_size: int = 1, extra_tags: list | None = None) -> str:
    """An Auto Scaling group of at most two, deleted (forced) and waited out in cleanup.

    A freshly created instance profile is refused as "Invalid IAM Instance Profile name" for a few
    seconds, so the create retries exactly that refusal, bounded.
    """
    name = ctx.unique_name("sim2real-asgssh-asg-")
    tags = [{"Key": "sim2real", "Value": "asgssh", "PropagateAtLaunch": True}] + (extra_tags or [])

    def _gone() -> None:
        if not asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
            return  # the check deleted it itself
        try:
            asg.update_auto_scaling_group(AutoScalingGroupName=name, MinSize=0, DesiredCapacity=0)
        except ClientError:
            pass
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
        deadline = time.monotonic() + _ASG_DRAIN_DEADLINE_S
        while asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
            if time.monotonic() > deadline:
                raise TimeoutError(f"ASG {name} still listed after {_ASG_DRAIN_DEADLINE_S}s")
            time.sleep(2.0)

    deadline = time.monotonic() + 120.0
    while True:
        try:
            asg.create_auto_scaling_group(
                AutoScalingGroupName=name, MinSize=0, MaxSize=max_size, DesiredCapacity=desired,
                VPCZoneIdentifier=subnet, Tags=tags,
                LaunchTemplate={"LaunchTemplateId": lt_id, "Version": version})
            break
        except ClientError as exc:
            fresh = "Invalid IAM Instance Profile" in str(exc)
            if not fresh or time.monotonic() > deadline:
                raise
            time.sleep(5.0)
    ctx.on_cleanup(lambda: _teardown(_gone, f"auto scaling group {name}", timeout_s=60.0))
    return name


def _group(asg, name: str) -> dict:
    groups = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(groups) == 1, f"describing {name} should return it once; got {groups!r}"
    return groups[0]


def _scale(asg, name: str, n: int) -> None:
    """Min=Desired=n, with Max raised to at least n."""
    current = _group(asg, name)["MaxSize"]
    asg.update_auto_scaling_group(AutoScalingGroupName=name, MinSize=n,
                                  MaxSize=max(current, n), DesiredCapacity=n)


def _in_service(asg, name: str, n: int) -> list[str]:
    """Poll until the group reports `n` InService instances; return their ids."""
    group = _poll(lambda: _group(asg, name),
                  lambda g: len([i for i in g["Instances"] if i["LifecycleState"] == "InService"]) >= n,
                  timeout_s=_SCALE_DEADLINE_S, interval_s=10.0,
                  description=f"{name} reaching {n} InService instance(s)")
    return sorted(i["InstanceId"] for i in group["Instances"] if i["LifecycleState"] == "InService")


_EC2_TRUST = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}


_SSM_CORE = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"


def _role(ctx, iam, *, ssm_core: bool) -> str:
    """An EC2-assumable role, optionally with AmazonSSMManagedInstanceCore attached."""
    name = ctx.unique_name("sim2real-asgssh-role-")
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_EC2_TRUST),
                    Tags=[{"Key": "sim2real", "Value": "asgssh"}])
    ctx.on_cleanup(lambda: _teardown(lambda: iam.delete_role(RoleName=name), f"role {name}"))
    if ssm_core:
        iam.attach_role_policy(RoleName=name, PolicyArn=_SSM_CORE)
        ctx.on_cleanup(lambda: _teardown(
            lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_SSM_CORE),
            f"policy attachment on {name}"))
    return name


def _profile(ctx, iam, role: str | None) -> str:
    """An instance profile holding `role` (or empty); the role is removed before the delete."""
    name = ctx.unique_name("sim2real-asgssh-profile-")
    iam.create_instance_profile(InstanceProfileName=name,
                                Tags=[{"Key": "sim2real", "Value": "asgssh"}])
    ctx.on_cleanup(lambda: _teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name),
                                     f"instance profile {name}"))
    if role:
        iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=role)
        ctx.on_cleanup(lambda: _teardown(
            lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=role),
            f"role {role} in profile {name}"))
    return name


def _public_estate(ctx, ec2) -> dict:
    """A VPC whose one subnet routes 0.0.0.0/0 to an internet gateway, and a security group with
    NO ingress at all: the SSM agent dials out, so nothing needs an inbound port."""
    vpc = _vpc(ctx, ec2, "10.80.0.0/16")
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})
    name = ctx.unique_name("sim2real-asgssh-igw-")
    igw = ec2.create_internet_gateway(
        TagSpecifications=_tagspec("internet-gateway", name))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw),
                                     f"internet gateway {igw}"))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(lambda: _teardown(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc), f"igw {igw} attachment"))
    subnet = _subnet(ctx, ec2, vpc, "10.80.1.0/24", _usable_az(ec2))
    name = ctx.unique_name("sim2real-asgssh-rt-")
    rt = ec2.create_route_table(VpcId=vpc, TagSpecifications=_tagspec("route-table", name))
    rt_id = rt["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_route_table(RouteTableId=rt_id),
                                     f"route table {rt_id}"))
    ec2.create_route(RouteTableId=rt_id, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    assoc = ec2.associate_route_table(RouteTableId=rt_id, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.disassociate_route_table(AssociationId=assoc),
                                     f"route table association {assoc}"))
    return {"vpc": vpc, "subnet": subnet, "sg": _sg(ctx, ec2, vpc)}


def _ssm_ping(ssm, ids: list[str]) -> dict:
    """{instance id: PingStatus} for whichever of `ids` SSM knows, paginated."""
    seen, kwargs = {}, {"Filters": [{"Key": "InstanceIds", "Values": ids}]}
    while True:
        page = ssm.describe_instance_information(**kwargs)
        seen.update({i["InstanceId"]: i.get("PingStatus") for i in page["InstanceInformationList"]})
        if not page.get("NextToken"):
            return seen
        kwargs["NextToken"] = page["NextToken"]

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
