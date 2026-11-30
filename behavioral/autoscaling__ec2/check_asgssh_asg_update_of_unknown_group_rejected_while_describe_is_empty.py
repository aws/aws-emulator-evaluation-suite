"""asgssh-asg-update-of-unknown-group-rejected-while-describe-is-empty."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asgssh-asg-update-of-unknown-group-rejected-while-describe-is-empty"
GROUP = "negative-boundary"
SERVICES = ["autoscaling", "ec2"]

_ASG_DRAIN_DEADLINE_S = 480.0


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An unknown group name is a ValidationError to Update but an empty list to Describe.

    A caller treating the two as equivalent not-found signals breaks on whichever it didn't check.
    The control is a real group: the identical update also launches an instance into its own subnet.
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    missing = ctx.unique_name("sim2real-asgssh-missing-")

    code, message = _error_code_and_message(lambda: asg.update_auto_scaling_group(
        AutoScalingGroupName=missing, MinSize=0, DesiredCapacity=0))
    assert (code, message) == ("ValidationError", "AutoScalingGroup name not found - null"), (
        f"updating the unknown group {missing!r} must be refused with the exact not-found "
        f"message; got {code!r}: {message!r}")
    found = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[missing])["AutoScalingGroups"]
    assert found == [], f"describing an unknown name returns an empty list; got {found!r}"

    # Positive control: a real group is found by the same describe and accepts the same update.
    est = _private_estate(ctx, ec2)
    lt_id = _launch_template(ctx, ec2, _instance_data(_al2023_ami(ec2), est["subnet"], est["sg"]))
    name = _asg(ctx, asg, lt_id, est["subnet"])
    both = asg.describe_auto_scaling_groups(
        AutoScalingGroupNames=[missing, name])["AutoScalingGroups"]
    assert [g["AutoScalingGroupName"] for g in both] == [name], (
        f"a describe naming both should return only the real group; got "
        f"{[g['AutoScalingGroupName'] for g in both]!r}")

    # The identical update accepted on the real group must do real work: launch an instance into
    # the private subnet it names, confirmed independently through EC2, not just flip ASG fields.
    asg.update_auto_scaling_group(AutoScalingGroupName=name, MinSize=1, DesiredCapacity=1)
    launched = _poll_launched_instance(ec2, est["subnet"], name)
    assert launched["SubnetId"] == est["subnet"], (
        f"the update should launch into subnet {est['subnet']!r}; got {launched['SubnetId']!r}")
    assert "PublicIpAddress" not in launched, (
        f"the private subnet assigns no public IP; instance got "
        f"{launched.get('PublicIpAddress')!r}")
    sg_ids = {g["GroupId"] for g in launched["SecurityGroups"]}
    assert sg_ids == {est["sg"]}, (
        f"the launched instance should carry only the group's own security group {est['sg']!r}; "
        f"got {sorted(sg_ids)!r}")

# ===== helpers (self-contained) =====
def _error_code_and_message(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error")


def _tagspec(resource_type: str, name: str) -> list[dict]:
    """Tag at CREATE, in the same call: an id-only EC2 resource is found only by its tag, never its name."""
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": "asgssh"}, {"Key": "Name", "Value": name}]}]


def _teardown(fn, what: str, *, timeout_s: float = 180.0) -> None:
    """Run one delete for on_cleanup: retry a dependency that is still draining, else raise.

    A NotFound counts as done. Anything else, or a dependency that never drains, raises so
    `cleanup_detail` records the leak.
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
                raise AssertionError(f"{what}: {code}: {exc}") from exc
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


def _nacl(ctx, ec2, vpc: str) -> str:
    name = ctx.unique_name("sim2real-asgssh-nacl-")
    acl = ec2.create_network_acl(VpcId=vpc, TagSpecifications=_tagspec("network-acl", name))
    acl_id = acl["NetworkAcl"]["NetworkAclId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_network_acl(NetworkAclId=acl_id),
                                     f"network acl {acl_id}"))
    return acl_id


def _ssh_fault_entries(ec2, acl_id: str, deny_rule: int = 50) -> None:
    """The scenario's NACL: deny inbound tcp/22 at `deny_rule`, allow all at 100, allow all out."""
    ec2.create_network_acl_entry(NetworkAclId=acl_id, RuleNumber=deny_rule, Protocol="6",
                                 RuleAction="deny", Egress=False, CidrBlock="0.0.0.0/0",
                                 PortRange={"From": 22, "To": 22})
    ec2.create_network_acl_entry(NetworkAclId=acl_id, RuleNumber=100, Protocol="-1",
                                 RuleAction="allow", Egress=False, CidrBlock="0.0.0.0/0")
    ec2.create_network_acl_entry(NetworkAclId=acl_id, RuleNumber=100, Protocol="-1",
                                 RuleAction="allow", Egress=True, CidrBlock="0.0.0.0/0")


def _default_acl(ec2, vpc: str) -> dict:
    acls = ec2.describe_network_acls(Filters=[{"Name": "vpc-id", "Values": [vpc]},
                                              {"Name": "default", "Values": ["true"]}])["NetworkAcls"]
    assert len(acls) == 1, f"a VPC has exactly one default network ACL; {vpc} reports {acls!r}"
    return acls[0]


def _associate(ctx, ec2, vpc: str, subnet: str, acl_id: str) -> str:
    """Move `subnet` onto `acl_id` (what CDK's NetworkAcl subnetSelection does); return the new id.

    The cleanup moves it back to the default ACL BY THE NEW ASSOCIATION ID, so the custom ACL is
    deletable — an ACL with an association refuses DeleteNetworkAcl with DependencyViolation, and
    the association.subnet-id filter is eventually consistent, so it is no handle for a teardown.
    """
    default_id = _default_acl(ec2, vpc)["NetworkAclId"]
    old = _subnet_association(ec2, default_id, subnet)
    new = ec2.replace_network_acl_association(AssociationId=old,
                                              NetworkAclId=acl_id)["NewAssociationId"]
    ctx.on_cleanup(lambda: _teardown(
        lambda: ec2.replace_network_acl_association(AssociationId=new, NetworkAclId=default_id),
        f"subnet {subnet} back onto the default ACL"))
    return new


def _subnet_association(ec2, acl_id: str, subnet: str) -> str:
    """The association id tying `subnet` to `acl_id`, read off the ACL itself (not the filter)."""
    acl = ec2.describe_network_acls(NetworkAclIds=[acl_id])["NetworkAcls"][0]
    ids = [a["NetworkAclAssociationId"] for a in acl["Associations"] if a["SubnetId"] == subnet]
    assert len(ids) == 1, f"{subnet} should have exactly one association on {acl_id}; got {ids!r}"
    return ids[0]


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
    resolves to), found by describe_images rather than pinned: AMI ids are per region and age out."""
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
    """The launch template's shape: t3.micro, IMDSv2, ONE interface in `subnet`, NO key."""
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
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationError" or "not found" not in str(exc):
                raise
            return  # gone between the describe and the update
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
        deadline = time.monotonic() + _ASG_DRAIN_DEADLINE_S
        while True:
            if not asg.describe_auto_scaling_groups(
                    AutoScalingGroupNames=[name])["AutoScalingGroups"]:
                break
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


def _poll_launched_instance(ec2, subnet: str, asg_name: str, *, timeout_s: float = 180.0) -> dict:
    """Poll EC2 for the one instance the ASG update launched into `subnet`; raises on timeout."""
    deadline = time.monotonic() + timeout_s
    while True:
        instances = [i for r in ec2.describe_instances(Filters=[
            {"Name": "subnet-id", "Values": [subnet]},
            {"Name": "tag:aws:autoscaling:groupName", "Values": [asg_name]},
            {"Name": "instance-state-name", "Values": ["pending", "running"]},
        ])["Reservations"] for i in r["Instances"]]
        if len(instances) == 1:
            return instances[0]
        if time.monotonic() > deadline:
            raise AssertionError(
                f"expected exactly one instance launched for {asg_name!r} in {subnet!r} "
                f"within {timeout_s}s; found {len(instances)}: {instances!r}")
        time.sleep(2.0)


def _private_estate(ctx, ec2) -> dict:
    """A VPC with one private subnet (no internet gateway, no public IP on launch) behind an ACL
    denying inbound tcp/22 at rule 50, and a security group allowing tcp/22 from the VPC CIDR
    only. No NAT gateway — nothing here needs egress."""
    vpc = _vpc(ctx, ec2, "10.80.0.0/16")
    subnet = _subnet(ctx, ec2, vpc, "10.80.1.0/24", _usable_az(ec2))
    acl = _nacl(ctx, ec2, vpc)
    _ssh_fault_entries(ec2, acl)
    _associate(ctx, ec2, vpc, subnet, acl)
    sg = _sg(ctx, ec2, vpc, ssh_from="10.80.0.0/16")
    return {"vpc": vpc, "subnet": subnet, "acl": acl, "sg": sg}

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
