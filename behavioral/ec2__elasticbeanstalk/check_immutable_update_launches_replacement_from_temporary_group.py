"""immutable-update-launches-replacement-from-temporary-group."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "immutable-update-launches-replacement-from-temporary-group"
GROUP = "environment-instances"
SERVICES = ["ec2", "elasticbeanstalk"]

LAUNCH_NS = "aws:autoscaling:launchconfiguration"
INSTANCE_TYPE = "t3.micro"
NEXT_TYPE = "t3.small"
UPDATE_NS = "aws:autoscaling:updatepolicy:rollingupdate"


def _shaped(value, prefix, what):
    """``value`` when it is a ``prefix-`` id of 8 to 17 hex digits; raise naming ``what``."""
    assert re.fullmatch(rf"{prefix}-[0-9a-f]{{8,17}}", value or ""), (
        f"{what} id does not have the {prefix}- form: {value!r}"
    )
    return value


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


def _cap(ctx, wanted: float) -> float:
    """A poll deadline no longer than the time the check has left."""
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 120.0))


def _poll(read, ok, label, budget_s):
    """Read until ``ok(value)``; back off from 2 s to 15 s; raise with the last value."""
    deadline = time.monotonic() + budget_s
    nap = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{label}: not reached in {budget_s:.0f}s, last read {value!r}")
        time.sleep(nap)
        nap = min(nap * 1.5, 15.0)


def _vpc_with_public_subnet(ctx, ec2, name):
    """Own VPC, routed public subnet in a zone running both instance types, and a bare group."""
    spec = [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]

    vpc = ec2.create_vpc(
        CidrBlock="10.63.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": spec}]
    )["Vpc"]["VpcId"]
    _shaped(vpc, "vpc", "the created VPC")
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc], WaiterConfig={"Delay": 1, "MaxAttempts": 60})
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})

    gateway = ec2.create_internet_gateway(
        TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": spec}]
    )["InternetGateway"]["InternetGatewayId"]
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

    pages = ec2.get_paginator("describe_instance_type_offerings").paginate(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [INSTANCE_TYPE, NEXT_TYPE]}],
    )
    offers = {}
    for page in pages:
        for o in page["InstanceTypeOfferings"]:
            offers.setdefault(o["Location"], set()).add(o["InstanceType"])
    offering_zones = {z for z, kinds in offers.items() if kinds == {INSTANCE_TYPE, NEXT_TYPE}}
    usable = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offering_zones
    )
    assert usable, f"no available zone runs both types; offerings were {offers!r}"

    subnet = ec2.create_subnet(
        VpcId=vpc,
        CidrBlock="10.63.4.0/24",
        AvailabilityZone=usable[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": spec}],
    )["Subnet"]["SubnetId"]
    _shaped(subnet, "subnet", "the created subnet")
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))

    table = ec2.create_route_table(
        VpcId=vpc, TagSpecifications=[{"ResourceType": "route-table", "Tags": spec}]
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_route_table(RouteTableId=table), "InvalidRouteTableID.NotFound")
    )
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=gateway)
    association = ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.disassociate_route_table(AssociationId=association),
            "InvalidAssociationID.NotFound",
        )
    )

    group = ec2.create_security_group(
        GroupName=f"{name}-app",
        Description="sim2real environment instances, no inbound rules",
        VpcId=vpc,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": spec}],
    )["GroupId"]
    _shaped(group, "sg", "the created security group")
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=group), "InvalidGroup.NotFound"))
    return vpc, subnet, group


def _trusted_role(ctx, iam, role_name, service, statements):
    """An IAM role ``service`` may assume, with ``statements`` as its one inline policy."""
    iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": service},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="grants",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": statements,
            }
        ),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="grants"), "NoSuchEntity"
        )
    )


def _env(eb, name):
    found = eb.describe_environments(EnvironmentNames=[name], IncludeDeleted=False)["Environments"]
    return found[0] if found else None


def _terminate_env(eb, name, budget_s):
    """Terminate the environment and wait until it is no longer listed as live."""
    env = _env(eb, name)
    if env is None or env["Status"] == "Terminated":
        return
    if env["Status"] != "Terminating":
        eb.terminate_environment(EnvironmentName=name, ForceTerminate=True)
    _poll(
        lambda: _env(eb, name),
        lambda e: e is None or e["Status"] == "Terminated",
        f"environment {name} terminated",
        budget_s,
    )


def _delete_application(eb, name):
    """Delete the application when it is still listed."""
    if eb.describe_applications(ApplicationNames=[name])["Applications"]:
        eb.delete_application(ApplicationName=name, TerminateEnvByForce=True)


def _instance(ec2, instance_id):
    return ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]


def _tag(instance, key):
    return {t["Key"]: t["Value"] for t in instance.get("Tags", [])}.get(key)


@tags("axis:happy-path", "cap:c4", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """In a single-instance environment, an update under the Immutable rolling-update policy launches
    the new-type instance from a group other than the environment's while the old one still runs,
    then leaves it in the original group and terminates the old instance.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/environmentmgmt-updates-immutable.html
    """
    eb = ctx.client("elasticbeanstalk")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ebimm-")

    vpc, subnet, group = _vpc_with_public_subnet(ctx, ec2, name)

    profile = f"{name}-host"
    _trusted_role(
        ctx,
        iam,
        profile,
        "ec2.amazonaws.com",
        [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": ["arn:aws:s3:::elasticbeanstalk-*", "arn:aws:s3:::elasticbeanstalk-*/*"],
            },
            {"Effect": "Allow", "Action": "elasticbeanstalk:PutInstanceStatistics", "Resource": "*"},
        ],
    )
    iam.create_instance_profile(InstanceProfileName=profile, Tags=[{"Key": "sim2real", "Value": CHECK}])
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
    iam.get_waiter("instance_profile_exists").wait(
        InstanceProfileName=profile, WaiterConfig={"Delay": 1, "MaxAttempts": 40}
    )

    # Enhanced health, which immutable updates require, reads these on the service's behalf.
    operator = f"{name}-svc"
    _trusted_role(
        ctx,
        iam,
        operator,
        "elasticbeanstalk.amazonaws.com",
        [
            {
                "Effect": "Allow",
                "Action": [
                    "autoscaling:DescribeAutoScalingGroups",
                    "autoscaling:DescribeAutoScalingInstances",
                    "autoscaling:DescribeNotificationConfigurations",
                    "autoscaling:DescribeScalingActivities",
                    "cloudformation:DescribeStackResource",
                    "cloudformation:DescribeStackResources",
                    "ec2:AssociateAddress",
                    "ec2:DescribeAddresses",
                    "ec2:DescribeInstanceStatus",
                    "ec2:DescribeInstances",
                    "ec2:DescribeSecurityGroups",
                    "ec2:GetConsoleOutput",
                    "elasticloadbalancing:DescribeInstanceHealth",
                    "elasticloadbalancing:DescribeLoadBalancers",
                    "elasticloadbalancing:DescribeTargetHealth",
                ],
                "Resource": "*",
            }
        ],
    )

    platforms = [
        s
        for s in eb.list_available_solution_stacks()["SolutionStacks"]
        if s.startswith("64bit Amazon Linux 2023") and "running Python" in s
    ]
    assert platforms, "no 64bit Amazon Linux 2023 Python solution stack is offered"

    eb.create_application(ApplicationName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _delete_application(eb, name))

    settings = [
        ("aws:elasticbeanstalk:environment", "EnvironmentType", "SingleInstance"),
        ("aws:elasticbeanstalk:environment", "ServiceRole", operator),
        ("aws:elasticbeanstalk:healthreporting:system", "SystemType", "enhanced"),
        ("aws:elasticbeanstalk:managedactions", "ManagedActionsEnabled", "false"),
        (UPDATE_NS, "RollingUpdateEnabled", "true"),
        (UPDATE_NS, "RollingUpdateType", "Immutable"),
        (LAUNCH_NS, "InstanceType", INSTANCE_TYPE),
        (LAUNCH_NS, "IamInstanceProfile", profile),
        (LAUNCH_NS, "DisableDefaultEC2SecurityGroup", "true"),
        (LAUNCH_NS, "SecurityGroups", group),
        ("aws:ec2:vpc", "VPCId", vpc),
        ("aws:ec2:vpc", "Subnets", subnet),
        ("aws:ec2:vpc", "AssociatePublicIpAddress", "true"),
    ]
    options = [{"Namespace": ns, "OptionName": opt, "Value": val} for ns, opt, val in settings]
    # A new instance profile can stay invisible to the service for a few seconds.
    for attempt in range(1, 9):
        try:
            eb.create_environment(
                ApplicationName=name,
                EnvironmentName=name,
                SolutionStackName=platforms[0],
                OptionSettings=options,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 8:
                raise
            time.sleep(min(2.0 * 2**attempt, 30.0))
    ctx.on_cleanup(lambda: _terminate_env(eb, name, _cap(ctx, 900.0)))

    settled = ("Ready", "Terminated")
    env = _poll(
        lambda: _env(eb, name),
        lambda e: e is not None and e["Status"] in settled,
        f"environment {name} launched",
        _cap(ctx, 1000.0),
    )
    assert env["Status"] == "Ready", f"the new environment settled as {env['Status']!r}"

    before = eb.describe_environment_resources(EnvironmentName=name)["EnvironmentResources"]
    groups = [g["Name"] for g in before["AutoScalingGroups"]]
    old_ids = sorted(_shaped(i["Id"], "i", "a listed instance") for i in before["Instances"])
    assert len(groups) == 1, f"the environment lists Auto Scaling groups {groups!r}"
    assert len(old_ids) == 1, f"the single-instance environment lists {old_ids!r}"
    old = _instance(ec2, old_ids[0])
    assert old["InstanceType"] == INSTANCE_TYPE, f"the first instance is a {old['InstanceType']!r}"

    eb.update_environment(
        EnvironmentName=name,
        OptionSettings=[{"Namespace": LAUNCH_NS, "OptionName": "InstanceType", "Value": NEXT_TYPE}],
    )
    # Launcher group of each new-type instance seen while the old instance was still running.
    overlap = {}

    def watch():
        found = ec2.describe_instances(Filters=[{"Name": "vpc-id", "Values": [vpc]}])
        seen = [i for r in found["Reservations"] for i in r["Instances"]]
        if any(i["InstanceId"] == old_ids[0] and i["State"]["Name"] == "running" for i in seen):
            for inst in seen:
                launcher = _tag(inst, "aws:autoscaling:groupName")
                if launcher and inst["InstanceType"] == NEXT_TYPE and inst["State"]["Name"] in (
                    "pending",
                    "running",
                ):
                    overlap.setdefault(inst["InstanceId"], set()).add(launcher)
        return _env(eb, name)

    env = _poll(
        watch,
        lambda e: e is not None and e["Status"] in settled,
        f"environment {name} updated",
        _cap(ctx, 1200.0),
    )
    assert env["Status"] == "Ready", f"after the update the environment is {env['Status']!r}"

    deployed = [
        c
        for c in eb.describe_configuration_settings(ApplicationName=name, EnvironmentName=name)[
            "ConfigurationSettings"
        ]
        if c.get("DeploymentStatus") == "deployed"
    ]
    assert len(deployed) == 1, f"the environment has {len(deployed)} deployed configurations"
    def deployed_values(namespace, option):
        return [
            o.get("Value")
            for o in deployed[0]["OptionSettings"]
            if o["Namespace"] == namespace and o["OptionName"] == option
        ]

    kinds = deployed_values(LAUNCH_NS, "InstanceType")
    assert kinds == [NEXT_TYPE], f"the deployed InstanceType settings are {kinds!r}"
    policy = deployed_values(UPDATE_NS, "RollingUpdateType")
    assert policy == ["Immutable"], f"the deployed RollingUpdateType settings are {policy!r}"

    after = eb.describe_environment_resources(EnvironmentName=name)["EnvironmentResources"]
    new_ids = sorted(_shaped(i["Id"], "i", "a listed instance") for i in after["Instances"])
    assert len(new_ids) == 1 and not set(new_ids) & set(old_ids), (
        f"after the update the environment lists {len(new_ids)} instances, "
        f"{len(set(new_ids) & set(old_ids))} of them from before the update"
    )
    assert [g["Name"] for g in after["AutoScalingGroups"]] == groups, (
        f"after the update the environment lists groups "
        f"{[g['Name'] for g in after['AutoScalingGroups']]!r}, expected the original {groups!r}"
    )
    launchers = overlap.get(new_ids[0], set())
    assert launchers - {groups[0]}, (
        f"while the old instance still ran, the new instance was seen in {len(launchers)} groups, "
        f"{len(launchers & {groups[0]})} of them the environment's own; expected another group"
    )
    fresh = _instance(ec2, new_ids[0])
    assert (fresh["State"]["Name"], fresh["InstanceType"]) == ("running", NEXT_TYPE), (
        f"the new instance is {fresh['State']['Name']!r} as {fresh['InstanceType']!r}"
    )
    assert _tag(fresh, "aws:autoscaling:groupName") == groups[0], (
        f"the new instance's group tag is {_tag(fresh, 'aws:autoscaling:groupName')!r}, "
        f"expected the original group {groups[0]!r}"
    )
    retired = _poll(
        lambda: _instance(ec2, old_ids[0])["State"]["Name"],
        lambda s: s == "terminated",
        "the instance from before the update terminating",
        _cap(ctx, 600.0),
    )
    assert retired == "terminated", f"the instance from before the update is {retired!r}"

    # Finish the long termination inside the check so the remaining teardown is quick.
    _terminate_env(eb, name, _cap(ctx, 900.0))
    final = _poll(
        lambda: _instance(ec2, new_ids[0])["State"]["Name"],
        lambda s: s == "terminated",
        "the new instance terminating with its environment",
        _cap(ctx, 600.0),
    )
    assert final == "terminated", f"the new instance is {final!r} after the environment ended"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
