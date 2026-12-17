"""environment-tags-reach-the-instance-it-launches."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "environment-tags-reach-the-instance-it-launches"
GROUP = "environment-tagging"
SERVICES = ["ec2", "elasticbeanstalk"]

_LAUNCH = "aws:autoscaling:launchconfiguration"
_ENVIRONMENT = "aws:elasticbeanstalk:environment"
_TAG_KEY = "sim2real-cost-center"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(ctx, read, done, what, budget_s):
    """Read until ``done(value)`` holds, within ``budget_s`` and the check's own time left."""
    left = ctx.time_left()
    left = 1700.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(budget_s, left - 120.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(2)


def _build_network(ctx, ec2, name):
    """A public subnet and an ingress-free group in a VPC of the check's own."""
    labels = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]

    def spec(kind):
        return [{"ResourceType": kind, "Tags": labels}]

    vpc = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"VPC id {vpc!r}"
    _poll(
        ctx,
        lambda: ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0]["State"],
        lambda s: s == "available",
        "the VPC to become available",
        120,
    )
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})
    gateway = ec2.create_internet_gateway(TagSpecifications=spec("internet-gateway"))[
        "InternetGateway"
    ]["InternetGatewayId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_internet_gateway(InternetGatewayId=gateway),
            "InvalidInternetGatewayID.NotFound",
        )
    )
    ec2.attach_internet_gateway(InternetGatewayId=gateway, VpcId=vpc)
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.detach_internet_gateway(InternetGatewayId=gateway, VpcId=vpc),
            "Gateway.NotAttached",
            "InvalidInternetGatewayID.NotFound",
        )
    )
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": ["t3.micro"]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers t3.micro; offerings were {sorted(offered)!r}"
    subnet = ec2.create_subnet(
        VpcId=vpc,
        CidrBlock="10.61.4.0/24",
        AvailabilityZone=zones[0],
        TagSpecifications=spec("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), f"subnet id {subnet!r}"
    table = ec2.create_route_table(VpcId=vpc, TagSpecifications=spec("route-table"))[
        "RouteTable"
    ]["RouteTableId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_route_table(RouteTableId=table), "InvalidRouteTableID.NotFound"
        )
    )
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=gateway)
    link = ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.disassociate_route_table(AssociationId=link),
            "InvalidAssociationID.NotFound",
        )
    )
    group = ec2.create_security_group(
        GroupName=name,
        Description="sim2real environment instances, no inbound rules",
        VpcId=vpc,
        TagSpecifications=spec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_security_group(GroupId=group), "InvalidGroup.NotFound")
    )
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", group), f"security group id {group!r}"
    return vpc, subnet, group


def _iam_role(ctx, iam, role, service, actions):
    """A role ``service`` may assume, holding one inline policy of ``actions``."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
        ],
    }
    iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="inline", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role, PolicyName="inline"), "NoSuchEntity"
        )
    )


def _roles(ctx, iam, name):
    """The instance profile and the service role an environment runs with."""
    profile = f"{name}-host"
    _iam_role(
        ctx,
        iam,
        profile,
        "ec2.amazonaws.com",
        ["elasticbeanstalk:PutInstanceStatistics", "s3:GetObject", "s3:ListBucket"],
    )
    iam.create_instance_profile(
        InstanceProfileName=profile, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_instance_profile(InstanceProfileName=profile), "NoSuchEntity")
    )
    iam.add_role_to_instance_profile(InstanceProfileName=profile, RoleName=profile)
    ctx.on_cleanup(
        _teardown(
            lambda: iam.remove_role_from_instance_profile(
                InstanceProfileName=profile, RoleName=profile
            ),
            "NoSuchEntity",
        )
    )
    service = f"{name}-svc"
    _iam_role(
        ctx,
        iam,
        service,
        "elasticbeanstalk.amazonaws.com",
        [
            "autoscaling:DescribeAutoScalingGroups",
            "autoscaling:DescribeAutoScalingInstances",
            "cloudformation:DescribeStackResource",
            "cloudformation:DescribeStackResources",
            "ec2:DescribeInstanceStatus",
            "ec2:DescribeInstances",
        ],
    )
    return profile, service


def _python_stack(eb):
    names = eb.list_available_solution_stacks()["SolutionStacks"]
    picks = [s for s in names if "Amazon Linux 2023" in s and "running Python" in s]
    assert picks, f"none of {len(names)} solution stacks is an Amazon Linux 2023 Python one"
    return picks[0]


def _describe(eb, env_name):
    found = eb.describe_environments(EnvironmentNames=[env_name], IncludeDeleted=True)[
        "Environments"
    ]
    return found[0] if found else None


def _launch(eb, app, env_name, stack, settings, env_tags):
    """Create the environment, retrying while new roles are not yet visible to the service."""
    for attempt in range(8):
        try:
            return eb.create_environment(
                ApplicationName=app,
                EnvironmentName=env_name,
                SolutionStackName=stack,
                OptionSettings=settings,
                Tags=env_tags,
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 7:
                raise
            time.sleep(min(20, 3 * 2**attempt))
    raise AssertionError("unreachable")


def _shut_down(ctx, eb, env_name):
    """Terminate the environment if it still runs, then wait until it reads Terminated."""
    env = _describe(eb, env_name)
    if env is None or env["Status"] == "Terminated":
        return
    if env["Status"] != "Terminating":
        eb.terminate_environment(EnvironmentName=env_name)
    _poll(
        ctx,
        lambda: _describe(eb, env_name),
        lambda e: e is None or e["Status"] == "Terminated",
        f"environment {env_name} to terminate",
        900,
    )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Tags given to CreateEnvironment land on the EC2 instance the environment launches, beside
    the environment-name and environment-id tags Elastic Beanstalk adds itself.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/using-features.tagging.html
    """
    eb = ctx.client("elasticbeanstalk")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-ebtg-")
    cost_center = f"cc-{name[-12:]}"

    vpc, subnet, group = _build_network(ctx, ec2, name)
    profile, service = _roles(ctx, iam, name)
    stack = _python_stack(eb)

    eb.create_application(ApplicationName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: eb.delete_application(ApplicationName=name, TerminateEnvByForce=True))
    settings = [
        {"Namespace": _ENVIRONMENT, "OptionName": "EnvironmentType", "Value": "SingleInstance"},
        {"Namespace": _ENVIRONMENT, "OptionName": "ServiceRole", "Value": service},
        {"Namespace": "aws:elasticbeanstalk:healthreporting:system", "OptionName": "SystemType",
         "Value": "basic"},
        {"Namespace": "aws:elasticbeanstalk:managedactions", "OptionName": "ManagedActionsEnabled",
         "Value": "false"},
        {"Namespace": _LAUNCH, "OptionName": "InstanceType", "Value": "t3.micro"},
        {"Namespace": _LAUNCH, "OptionName": "IamInstanceProfile", "Value": profile},
        {"Namespace": _LAUNCH, "OptionName": "DisableDefaultEC2SecurityGroup", "Value": "true"},
        {"Namespace": _LAUNCH, "OptionName": "SecurityGroups", "Value": group},
        {"Namespace": "aws:ec2:vpc", "OptionName": "VPCId", "Value": vpc},
        {"Namespace": "aws:ec2:vpc", "OptionName": "Subnets", "Value": subnet},
        {"Namespace": "aws:ec2:vpc", "OptionName": "AssociatePublicIpAddress", "Value": "true"},
    ]
    env_tags = [{"Key": "sim2real", "Value": CHECK}, {"Key": _TAG_KEY, "Value": cost_center}]
    created = _launch(eb, name, name, stack, settings, env_tags)
    ctx.on_cleanup(lambda: _shut_down(ctx, eb, name))
    env_id = created["EnvironmentId"]
    assert re.fullmatch(r"e-[a-z0-9]{10}", env_id), f"environment id {env_id!r} is not e-<10>"

    env = _poll(
        ctx,
        lambda: _describe(eb, name),
        lambda e: e is not None and e["Status"] in ("Ready", "Terminated"),
        f"environment {name} to launch",
        1000,
    )
    assert env["Status"] == "Ready", f"the environment ended {env['Status']!r}, not Ready"

    listed = eb.describe_environment_resources(EnvironmentName=name)["EnvironmentResources"][
        "Instances"
    ]
    assert len(listed) == 1, f"a single-instance environment lists {len(listed)} instances"
    instance_id = listed[0]["Id"]
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), f"instance id {instance_id!r}"

    instance = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    on_instance = {t["Key"]: t["Value"] for t in instance.get("Tags", [])}
    assert on_instance.get(_TAG_KEY) == cost_center, (
        f"the instance carries {_TAG_KEY}={on_instance.get(_TAG_KEY)!r}, expected {cost_center!r}"
    )
    assert on_instance.get("elasticbeanstalk:environment-name") == name, (
        f"environment-name tag on the instance is "
        f"{on_instance.get('elasticbeanstalk:environment-name')!r}"
    )
    assert on_instance.get("elasticbeanstalk:environment-id") == env_id, (
        f"environment-id tag on the instance is "
        f"{on_instance.get('elasticbeanstalk:environment-id')!r}, expected {env_id!r}"
    )
    assert on_instance.get("Name") == name, f"Name tag on the instance is {on_instance.get('Name')!r}"

    # The tag is queryable through EC2's own tag filter, scoped to the check's VPC.
    by_tag = [
        i["InstanceId"]
        for page in ec2.get_paginator("describe_instances").paginate(
            Filters=[
                {"Name": f"tag:{_TAG_KEY}", "Values": [cost_center]},
                {"Name": "vpc-id", "Values": [vpc]},
                {"Name": "instance-state-name", "Values": ["pending", "running"]},
            ]
        )
        for r in page["Reservations"]
        for i in r["Instances"]
    ]
    assert by_tag == [instance_id], f"the tag filter found {len(by_tag)} instances, expected one"

    env_arn = env["EnvironmentArn"]
    on_env = {
        t["Key"]: t["Value"]
        for t in eb.list_tags_for_resource(ResourceArn=env_arn)["ResourceTags"]
    }
    assert on_env.get(_TAG_KEY) == cost_center, (
        f"the environment itself carries {_TAG_KEY}={on_env.get(_TAG_KEY)!r}"
    )

    # Terminate here, so the teardown that follows stays short.
    _shut_down(ctx, eb, name)
    state = _poll(
        ctx,
        lambda: ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][
            0
        ]["State"]["Name"],
        lambda s: s == "terminated",
        "the environment's instance to terminate",
        300,
    )
    assert state == "terminated", f"after termination the instance is {state!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
