"""asgssh-asg-instance-carries-all-three-ssh-faults."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asgssh-asg-instance-carries-all-three-ssh-faults"
GROUP = "environment-fidelity"
SERVICES = ["autoscaling", "ec2"]

_SCALE_DEADLINE_S = 480.0
_ASG_DRAIN_DEADLINE_S = 480.0


@tags("axis:happy-path", "concern:e2e", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An instance the ASG launches from a keyless template holds all three SSH faults at once.

    It inherits the absent key, lands with no public address in the group's private subnet, and
    sits behind that subnet's ACL deny-tcp/22 rule.
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    est = _private_estate(ctx, ec2)
    lt_id = _launch_template(ctx, ec2, _instance_data(_al2023_ami(ec2), est["subnet"], est["sg"]))
    name = _asg(ctx, asg, lt_id, est["subnet"])

    at_rest = _group(asg, name)
    assert (at_rest["DesiredCapacity"], at_rest["Instances"]) == (0, []), (
        f"the group deploys empty; it reads Desired={at_rest['DesiredCapacity']!r} "
        f"Instances={at_rest['Instances']!r}")
    _scale(asg, name, 1)
    ids = _in_service(asg, name, 1)
    assert len(ids) == 1, f"the group should hold exactly one InService instance; got {ids!r}"

    inst = _instance(ec2, ids[0])
    assert "KeyName" not in inst, f"root cause 1: no key pair, yet KeyName={inst.get('KeyName')!r}"
    assert "PublicIpAddress" not in inst, (
        f"root cause 2: no public address, yet PublicIpAddress={inst.get('PublicIpAddress')!r}")
    assert inst["SubnetId"] == est["subnet"], (
        f"the instance should land in the group's subnet {est['subnet']!r}; got {inst['SubnetId']!r}")
    subnet = ec2.describe_subnets(SubnetIds=[inst["SubnetId"]])["Subnets"][0]
    assert subnet["MapPublicIpOnLaunch"] is False, (
        f"the subnet must not map public IPs; MapPublicIpOnLaunch={subnet['MapPublicIpOnLaunch']!r}")
    acls = _acl_for_subnet(ec2, inst["SubnetId"], est["acl"])
    assert acls == [est["acl"]], f"the instance's subnet resolves to ACL(s) {acls!r}"
    ingress = sorted((e["RuleNumber"], e["RuleAction"], e["Protocol"], e.get("PortRange"))
                     for e in _acl_entries(ec2, acls[0]) if not e["Egress"])
    assert ingress[0] == (50, "deny", "6", {"From": 22, "To": 22}), (
        f"root cause 3: the first ingress rule should deny tcp/22; ingress reads {ingress!r}")
    assert ingress[1][:2] == (100, "allow"), f"the allow-all should follow at 100; got {ingress!r}"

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


def _tagspec(resource_type: str, name: str) -> list[dict]:
    """Tag at CREATE, in the same call: an id-only EC2 resource can be found by its tag alone."""
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": "asgssh"}, {"Key": "Name", "Value": name}]}]


def _teardown(fn, *, timeout_s: float = 180.0) -> None:
    """Run one delete for on_cleanup: retry a dependency that is still draining, then raise.

    A NotFound counts as done. Anything else, or a dependency that never drains, raises so the
    runner records it in cleanup_detail — a teardown reports failure by raising, never by printing.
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
                raise
        time.sleep(5.0)


def _vpc(ctx, ec2, cidr: str) -> str:
    """A tagged VPC of our own, deleted last (every child registers its cleanup after this one)."""
    name = ctx.unique_name("sim2real-asgssh-vpc-")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tagspec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc)))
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
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_subnet(SubnetId=sid)))
    return sid


def _nacl(ctx, ec2, vpc: str) -> str:
    name = ctx.unique_name("sim2real-asgssh-nacl-")
    acl = ec2.create_network_acl(VpcId=vpc, TagSpecifications=_tagspec("network-acl", name))
    acl_id = acl["NetworkAcl"]["NetworkAclId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_network_acl(NetworkAclId=acl_id)))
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
        lambda: ec2.replace_network_acl_association(AssociationId=new, NetworkAclId=default_id)))
    return new


def _subnet_association(ec2, acl_id: str, subnet: str) -> str:
    """The association id tying `subnet` to `acl_id`, read off the ACL itself (not the filter)."""
    acl = ec2.describe_network_acls(NetworkAclIds=[acl_id])["NetworkAcls"][0]
    ids = [a["NetworkAclAssociationId"] for a in acl["Associations"] if a["SubnetId"] == subnet]
    assert len(ids) == 1, f"{subnet} should have exactly one association on {acl_id}; got {ids!r}"
    return ids[0]


def _acl_for_subnet(ec2, subnet: str, want: str) -> list[str]:
    """The ACL ids association.subnet-id resolves `subnet` to, polled until it reads `want`.

    The filter is eventually consistent: for seconds after ReplaceNetworkAclAssociation it still
    resolves to the previous ACL. The poll exits on convergence OR the deadline and returns the
    last read, so the caller's equality assertion is what grades it.
    """
    deadline = time.monotonic() + 120.0
    while True:
        got = [a["NetworkAclId"] for a in ec2.describe_network_acls(
            Filters=[{"Name": "association.subnet-id", "Values": [subnet]}])["NetworkAcls"]]
        if got == [want] or time.monotonic() > deadline:
            return got
        time.sleep(3.0)


def _sg(ctx, ec2, vpc: str, ssh_from: str | None = None) -> str:
    """A security group with no ingress, or with tcp/22 from `ssh_from` only (never 0.0.0.0/0)."""
    name = ctx.unique_name("sim2real-asgssh-sg-")
    sg = ec2.create_security_group(VpcId=vpc, GroupName=name, Description="sim2real asgssh",
                                   TagSpecifications=_tagspec("security-group", name))["GroupId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_security_group(GroupId=sg)))
    if ssh_from:
        ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
            "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
            "IpRanges": [{"CidrIp": ssh_from}]}])
    return sg


def _acl_entries(ec2, acl_id: str) -> list[dict]:
    return ec2.describe_network_acls(NetworkAclIds=[acl_id])["NetworkAcls"][0]["Entries"]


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
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id)))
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
                {"Key": "sim2real", "Value": "asgssh"}]}]}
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
    ctx.on_cleanup(lambda: _teardown(_gone, timeout_s=60.0))
    return name


def _group(asg, name: str) -> dict:
    groups = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(groups) == 1, f"describing {name} should return it once; got {groups!r}"
    return groups[0]


def _scale(asg, name: str, n: int) -> None:
    """Min=Desired=n, Max raised to at least n."""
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


def _instance(ec2, iid: str) -> dict:
    return ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]


def _private_estate(ctx, ec2) -> dict:
    """A private network: a VPC with one private subnet (no internet gateway, no public IP on
    launch) behind an ACL denying inbound tcp/22 at rule 50, and a security group allowing tcp/22
    from the VPC CIDR only. No NAT gateway — nothing here needs egress."""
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
