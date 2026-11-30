"""security-group-no-ingress-keeps-empty-list-and-default-egress."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "security-group-no-ingress-keeps-empty-list-and-default-egress"
GROUP = "environment-fidelity"
SERVICES = ["ec2", "ssm"]

_SSM_ONLINE_DEADLINE_S = 600
_AL2023_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_SSM_CORE_POLICY_ARN = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_INSTANCE_TYPE = "t3.micro"
_VPC_CIDR = "10.91.0.0/16"
_SUBNET_CIDR = "10.91.1.0/24"
_OPEN_EGRESS = [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]
_THROTTLE = ("Throttling", "ThrottlingException", "RequestLimitExceeded", "TooManyUpdates")


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "concern:e2e",
      "plane:control")
def run(ctx) -> None:
    """A security group created with no ingress reports IpPermissions == [] while EC2 applies a
    default allow-all egress rule nobody asked for; that one rule is what lets an instance reach
    SSM, since a twin instance whose only group is missing it never registers at all.
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")

    net = _build_network(ctx, ec2)
    profile = _ssm_profile(ctx, iam)
    ami = _al2023_ami(ssm)

    sg_with = _create_sg(ctx, ec2, net["vpc"], "with-egress")
    sg_without = _create_sg(ctx, ec2, net["vpc"], "no-egress")

    # The subject: a freshly created group carries zero ingress rules and exactly the one
    # allow-all egress rule EC2 applied without being asked.
    group = _describe(ec2, sg_with)
    assert group["IpPermissions"] == [], (
        f"a group created with no ingress must report an EMPTY IpPermissions list, got "
        f"{group['IpPermissions']!r}"
    )
    egress = group["IpPermissionsEgress"]
    assert len(egress) == 1, (
        f"EC2 applies exactly one default egress rule; DescribeSecurityGroups reports {egress!r}"
    )
    assert egress[0]["IpProtocol"] == "-1", (
        f"the default egress rule covers every protocol, so IpProtocol is the literal '-1'; got "
        f"{egress[0]['IpProtocol']!r}"
    )
    assert [r["CidrIp"] for r in egress[0]["IpRanges"]] == ["0.0.0.0/0"], (
        f"the default egress rule allows every destination; got IpRanges {egress[0]['IpRanges']!r}"
    )
    assert "FromPort" not in egress[0] and "ToPort" not in egress[0], (
        f"an all-protocol rule carries NO port range — an emulator that fills in 0-65535 has "
        f"changed the rule's meaning while looking correct; got {sorted(egress[0])!r}"
    )

    # Break exactly the one thing: the twin keeps the same empty ingress but loses its only
    # egress rule, so nothing but that one rule differs between the two groups.
    revoked = ec2.revoke_security_group_egress(GroupId=sg_without, IpPermissions=_OPEN_EGRESS)
    assert revoked.get("Return") is True, (
        f"RevokeSecurityGroupEgress must Return true, got {revoked!r}"
    )
    without = _describe(ec2, sg_without)
    assert without["IpPermissions"] == [] and without["IpPermissionsEgress"] == [], (
        f"the twin group must carry zero rules in both directions after the revoke; got "
        f"IpPermissions={without['IpPermissions']!r} "
        f"IpPermissionsEgress={without['IpPermissionsEgress']!r}"
    )

    # Launch both at the same moment, in the same subnet, under the same AMI and role — the one
    # egress rule is the only thing that can explain a difference in what happens next.
    iid_with = _launch(ctx, ec2, net["subnet"], sg_with, profile, ami, "with-egress")
    iid_without = _launch(ctx, ec2, net["subnet"], sg_without, profile, ami, "no-egress")

    # The terminal read is at the SSM consumer, not at the EC2 producer: a security group's
    # egress rule has no SSM envelope of its own, so only a real registration proves it mattered.
    online = _poll(
        lambda: _instance_info(ssm, iid_with),
        lambda info: info is not None and info.get("PingStatus") == "Online",
        timeout_s=_SSM_ONLINE_DEADLINE_S,
        what=f"the SSM agent on {iid_with} (its group keeps the default egress rule) coming Online",
    )
    assert online["PingStatus"] == "Online", f"instance {iid_with!r} is {online!r}"

    never = _instance_info(ssm, iid_without)
    assert never is None, (
        f"an instance whose only group has ZERO egress rules has no path out at all, so it must "
        f"never phone the SSM service; DescribeInstanceInformation reported it anyway: {never!r}"
    )


# ===== helpers =====
def _usable_zone(ec2) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}])["InstanceTypeOfferings"]}
    available = {z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]}
    usable = sorted(offered & available)
    assert usable, (
        f"no available AZ offers {_INSTANCE_TYPE!r}; offered {sorted(offered)!r}, "
        f"available {sorted(available)!r}"
    )
    return usable[0]


def _build_network(ctx, ec2) -> dict:
    """A VPC with one public subnet, created fresh so the twin instances share a network that
    nothing pre-existing shaped."""
    tag = [{"Key": "sim2real", "Value": "sg-noingress-defaultegress"}]
    vpc = ec2.create_vpc(CidrBlock=_VPC_CIDR,
                         TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: ec2.delete_vpc(VpcId=vpc))
    ec2.get_waiter("vpc_available").wait(
        VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 300}
    )

    igw = ec2.create_internet_gateway(
        TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": tag}]
    )["InternetGateway"]["InternetGatewayId"]
    # Registered BEFORE attach, so LIFO detaches before it deletes: a cleanup that popped delete
    # first would hand EC2 a still-attached gateway and fail.
    ctx.on_cleanup(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc))

    main_rt = ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [vpc]}])["RouteTables"]
    assert len(main_rt) == 1, (
        f"a freshly created VPC must have exactly one (main) route table; got {main_rt!r}"
    )
    ec2.create_route(RouteTableId=main_rt[0]["RouteTableId"],
                     DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)

    zone = _usable_zone(ec2)
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock=_SUBNET_CIDR, AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_subnet_when_drained(ec2, subnet))
    ec2.modify_subnet_attribute(SubnetId=subnet, MapPublicIpOnLaunch={"Value": True})
    return {"vpc": vpc, "igw": igw, "subnet": subnet, "zone": zone}


def _delete_subnet_when_drained(ec2, subnet: str, timeout_s: float = 180.0) -> None:
    """A subnet cannot be deleted while a just-terminated instance's ENI is still draining."""
    deadline = time.monotonic() + timeout_s
    enis = [1]
    while time.monotonic() < deadline:
        enis = ec2.describe_network_interfaces(
            Filters=[{"Name": "subnet-id", "Values": [subnet]}])["NetworkInterfaces"]
        if not enis:
            break
        time.sleep(5)
    else:
        raise AssertionError(f"subnet {subnet} never drained its ENIs: {enis!r}")
    ec2.delete_subnet(SubnetId=subnet)


def _create_sg(ctx, ec2, vpc: str, label: str) -> str:
    gid = ec2.create_security_group(
        GroupName=ctx.unique_name(f"sim2real-scn-noingress-{label}-"),
        Description=f"sim2real no-ingress security group ({label})",
        VpcId=vpc,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": "sg-noingress-defaultegress"}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda: ec2.delete_security_group(GroupId=gid))
    return gid


def _describe(ec2, group_id: str) -> dict:
    groups = []
    for page in ec2.get_paginator("describe_security_groups").paginate(GroupIds=[group_id]):
        groups.extend(page["SecurityGroups"])
    assert len(groups) == 1, f"describe_security_groups returned {len(groups)} groups for {group_id!r}"
    return groups[0]


def _al2023_ami(ssm) -> str:
    ami = ssm.get_parameter(Name=_AL2023_AMI_PARAM)["Parameter"]["Value"]
    assert ami.startswith("ami-"), f"the SSM parameter should hold an AMI id, got {ami!r}"
    return ami


def _ssm_profile(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-scn-ec2ssm-")
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                       "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": "sg-noingress-defaultegress"}])
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    iam.attach_role_policy(RoleName=name, PolicyArn=_SSM_CORE_POLICY_ARN)
    ctx.on_cleanup(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_SSM_CORE_POLICY_ARN))
    iam.create_instance_profile(InstanceProfileName=name,
                                Tags=[{"Key": "sim2real", "Value": "sg-noingress-defaultegress"}])
    ctx.on_cleanup(lambda: iam.delete_instance_profile(InstanceProfileName=name))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=name, RoleName=name))
    return name


def _launch(ctx, ec2, subnet: str, sg: str, profile: str, ami: str, label: str) -> str:
    kwargs = dict(ImageId=ami, InstanceType=_INSTANCE_TYPE, MinCount=1, MaxCount=1,
                  SubnetId=subnet, SecurityGroupIds=[sg],
                  IamInstanceProfile={"Name": profile},
                  MetadataOptions={"HttpTokens": "required"},
                  TagSpecifications=[{"ResourceType": "instance",
                                      "Tags": [{"Key": "sim2real",
                                                "Value": "sg-noingress-defaultegress"},
                                               {"Key": "Name", "Value": label}]}])
    deadline = time.monotonic() + 120.0
    last = None
    while time.monotonic() < deadline:
        try:
            iid = ec2.run_instances(**kwargs)["Instances"][0]["InstanceId"]
            break
        except ClientError as exc:
            last = exc.response["Error"]["Code"]
            # A brand-new instance profile is not immediately resolvable by RunInstances.
            if last not in ("InvalidParameterValue",) + _THROTTLE:
                raise
            time.sleep(5)
    else:
        raise AssertionError(
            f"RunInstances for {label!r} never accepted the instance profile within 120s; "
            f"last error code was {last!r}"
        )
    ctx.on_cleanup(lambda: _terminate(ec2, iid))
    return iid


def _terminate(ec2, iid: str) -> None:
    try:
        ec2.terminate_instances(InstanceIds=[iid])
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=[iid], WaiterConfig={"Delay": 2, "MaxAttempts": 300}
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise


def _instance_info(ssm, iid: str) -> dict | None:
    for page in ssm.get_paginator("describe_instance_information").paginate(
            Filters=[{"Key": "InstanceIds", "Values": [iid]}]):
        for info in page["InstanceInformationList"]:
            if info.get("InstanceId") == iid:
                return info
    return None


def _poll(probe, predicate, *, timeout_s: float, interval_s: float = 10.0, what: str = "condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{what} not met within {timeout_s}s. Last result: {last!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
