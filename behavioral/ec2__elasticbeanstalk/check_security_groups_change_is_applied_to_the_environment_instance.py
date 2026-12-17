"""security-groups-change-is-applied-to-the-environment-instance."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "security-groups-change-is-applied-to-the-environment-instance"
GROUP = "environment-instances"
SERVICES = ["ec2", "elasticbeanstalk"]

_LAUNCH_NS = "aws:autoscaling:launchconfiguration"
_TYPE = "t3.micro"
_STACK_RE = re.compile(r"64bit Amazon Linux 2023 v[\d.]+ running Python 3\.\d+")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; swallow only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, ready, label, limit_s):
    """Re-read until ``ready`` holds, pausing 2 s growing to 15 s; raise naming the last read."""
    stop = time.monotonic() + limit_s
    pause = 2.0
    while True:
        seen = read()
        if ready(seen):
            return seen
        if time.monotonic() >= stop:
            raise AssertionError(f"{label}: not reached in {limit_s:.0f}s, last read {seen!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _vpc(ctx, ec2, label):
    """An IGW-routed VPC with one public subnet in a zone offering the instance type, and two groups."""
    marks = [{"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}]

    def spec(kind):
        return [{"ResourceType": kind, "Tags": marks}]

    vpc = ec2.create_vpc(CidrBlock="10.62.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"the created VPC id has the shape {vpc!r}"
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc], WaiterConfig={"Delay": 1, "MaxAttempts": 90})
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})

    gw = ec2.create_internet_gateway(TagSpecifications=spec("internet-gateway"))[
        "InternetGateway"
    ]["InternetGatewayId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=gw),
                  "InvalidInternetGatewayID.NotFound")
    )
    ec2.attach_internet_gateway(InternetGatewayId=gw, VpcId=vpc)
    ctx.on_cleanup(
        _teardown(lambda: ec2.detach_internet_gateway(InternetGatewayId=gw, VpcId=vpc),
                  "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound")
    )

    pages = ec2.get_paginator("describe_instance_type_offerings").paginate(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
    )
    offered = {o["Location"] for p in pages for o in p["InstanceTypeOfferings"]}
    up = {
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    }
    zones = sorted(up & offered)
    assert zones, f"no available zone offers {_TYPE!r}; available zones {sorted(up)!r}"

    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.62.4.0/24", AvailabilityZone=zones[0],
        TagSpecifications=spec("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), (
        f"the created subnet id has the shape {subnet!r}"
    )
    table = ec2.create_route_table(VpcId=vpc, TagSpecifications=spec("route-table"))[
        "RouteTable"
    ]["RouteTableId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_route_table(RouteTableId=table), "InvalidRouteTableID.NotFound")
    )
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=gw)
    link = ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.disassociate_route_table(AssociationId=link),
                  "InvalidAssociationID.NotFound")
    )
    # No ingress at all: the instance only has to reach the service, never be reached.
    groups = []
    for which in ("first", "second"):
        group = ec2.create_security_group(
            GroupName=f"{label}-{which}", Description="sim2real environment instances, no ingress",
            VpcId=vpc, TagSpecifications=spec("security-group"),
        )["GroupId"]
        ctx.on_cleanup(_teardown(lambda g=group: ec2.delete_security_group(GroupId=g),
                                 "InvalidGroup.NotFound"))
        assert re.fullmatch(r"sg-[0-9a-f]{8,17}", group), (
            f"the created {which} group id has the shape {group!r}"
        )
        groups.append(group)
    return vpc, subnet, groups


def _service_roles(ctx, iam, label):
    """The instance profile and the service role the environment runs with, inline policies only."""
    created = {}
    for suffix, principal, actions, resources in (
        ("node", "ec2.amazonaws.com",
         ["s3:GetObject", "s3:ListBucket", "s3:PutObject", "elasticbeanstalk:PutInstanceStatistics"],
         ["arn:aws:s3:::elasticbeanstalk-*", "arn:aws:s3:::elasticbeanstalk-*/*",
          f"arn:aws:elasticbeanstalk:{ctx.region}:{ctx.account}:*"]),
        ("ebsvc", "elasticbeanstalk.amazonaws.com",
         ["ec2:DescribeInstances", "ec2:DescribeInstanceStatus",
          "autoscaling:DescribeAutoScalingGroups", "autoscaling:DescribeAutoScalingInstances",
          "cloudformation:DescribeStackResource", "cloudformation:DescribeStackResources"],
         ["*"]),
    ):
        role = f"{label}-{suffix}"
        iam.create_role(
            RoleName=role,
            AssumeRolePolicyDocument=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                               "Principal": {"Service": principal}}],
            }),
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
        iam.put_role_policy(
            RoleName=role, PolicyName="environment",
            PolicyDocument=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": actions, "Resource": resources}],
            }),
        )
        ctx.on_cleanup(
            _teardown(lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="environment"),
                      "NoSuchEntity")
        )
        created[suffix] = role
    profile = created["node"]
    iam.create_instance_profile(InstanceProfileName=profile, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_instance_profile(InstanceProfileName=profile), "NoSuchEntity")
    )
    iam.add_role_to_instance_profile(InstanceProfileName=profile, RoleName=profile)
    ctx.on_cleanup(
        _teardown(lambda: iam.remove_role_from_instance_profile(
            InstanceProfileName=profile, RoleName=profile), "NoSuchEntity")
    )
    return profile, created["ebsvc"]


def _groups_named_by_id(ec2, vpc, group_id):
    """The ids of the VPC's groups whose id filter matches ``group_id``."""
    pages = ec2.get_paginator("describe_security_groups").paginate(
        Filters=[{"Name": "vpc-id", "Values": [vpc]}, {"Name": "group-id", "Values": [group_id]}]
    )
    return [g["GroupId"] for p in pages for g in p["SecurityGroups"]]


def _describe(eb, env_name):
    found = eb.describe_environments(EnvironmentNames=[env_name], IncludeDeleted=False)["Environments"]
    return found[0] if found else None


def _end(eb, env_name):
    """Terminate the environment if it still exists and wait until it is gone."""
    env = _describe(eb, env_name)
    if env is None or env["Status"] == "Terminated":
        return
    if env["Status"] != "Terminating":
        eb.terminate_environment(EnvironmentName=env_name)
    _until(lambda: _describe(eb, env_name),
           lambda e: e is None or e["Status"] == "Terminated",
           f"environment {env_name} terminating", 900)


def _settled(eb, env_name, limit_s):
    env = _until(lambda: _describe(eb, env_name),
                 lambda e: e is not None and e["Status"] in ("Ready", "Terminated"),
                 f"environment {env_name} settling", limit_s)
    assert env["Status"] == "Ready", f"the environment settled as {env['Status']!r}, not Ready"
    return env


def _deployed_value(eb, app, env_name, namespace, option):
    configs = eb.describe_configuration_settings(ApplicationName=app, EnvironmentName=env_name)[
        "ConfigurationSettings"
    ]
    live = [c for c in configs if c.get("DeploymentStatus") == "deployed"]
    assert len(live) == 1, (
        f"expected one deployed configuration, statuses {[c.get('DeploymentStatus') for c in configs]!r}"
    )
    values = [o.get("Value") for o in live[0]["OptionSettings"]
              if o["Namespace"] == namespace and o["OptionName"] == option]
    assert len(values) == 1, f"{namespace}/{option} appears {len(values)} times in the deployed set"
    return values[0]


def _instance_ids(eb, env_name):
    return sorted(i["Id"] for i in eb.describe_environment_resources(EnvironmentName=env_name)[
        "EnvironmentResources"]["Instances"])


def _instance(ec2, instance_id):
    return ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing the SecurityGroups option of a Ready environment runs an environment update after
    which its EC2 instance carries only the new group, so EC2 can delete the group it replaced.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/environment-configuration-methods-after.html
    """
    eb = ctx.client("elasticbeanstalk")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    label = ctx.unique_name("sim2real-xsvc-ebsg-")

    vpc, subnet, (first_group, second_group) = _vpc(ctx, ec2, label)
    profile, service_role = _service_roles(ctx, iam, label)

    stacks = [s for s in eb.list_available_solution_stacks()["SolutionStacks"]
              if _STACK_RE.fullmatch(s)]
    assert stacks, "no 64bit Amazon Linux 2023 Python solution stack is offered"

    eb.create_application(ApplicationName=label, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: eb.delete_application(ApplicationName=label, TerminateEnvByForce=True)))

    def opt(namespace, option, value):
        return {"Namespace": namespace, "OptionName": option, "Value": value}

    settings = [
        opt("aws:elasticbeanstalk:environment", "EnvironmentType", "SingleInstance"),
        opt("aws:elasticbeanstalk:environment", "ServiceRole", service_role),
        opt("aws:elasticbeanstalk:healthreporting:system", "SystemType", "basic"),
        opt("aws:elasticbeanstalk:managedactions", "ManagedActionsEnabled", "false"),
        opt(_LAUNCH_NS, "InstanceType", _TYPE),
        opt(_LAUNCH_NS, "IamInstanceProfile", profile),
        opt(_LAUNCH_NS, "DisableDefaultEC2SecurityGroup", "true"),
        opt(_LAUNCH_NS, "SecurityGroups", first_group),
        opt("aws:ec2:vpc", "VPCId", vpc),
        opt("aws:ec2:vpc", "Subnets", subnet),
        opt("aws:ec2:vpc", "AssociatePublicIpAddress", "true"),
    ]
    # A fresh instance profile or security group can be unknown to the service for a short while.
    for attempt in range(1, 9):
        try:
            eb.create_environment(
                ApplicationName=label, EnvironmentName=label, SolutionStackName=stacks[0],
                OptionSettings=settings, Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            settling = ("InvalidParameterValue", "ConfigurationValidationException")
            if exc.response["Error"]["Code"] not in settling or attempt == 8:
                raise
            time.sleep(min(2.0 * attempt, 12.0))
    ctx.on_cleanup(lambda: _end(eb, label))

    launched = _settled(eb, label, 1100)
    before = _instance_ids(eb, label)
    assert len(before) == 1, f"a single-instance environment reports {len(before)} instances"
    first_groups = [g["GroupId"] for g in _instance(ec2, before[0])["SecurityGroups"]]
    assert first_groups == [first_group], (
        f"before the change the instance carries {len(first_groups)} groups, "
        f"first-group={first_group in first_groups!r}"
    )

    answer = eb.update_environment(
        EnvironmentName=label, OptionSettings=[opt(_LAUNCH_NS, "SecurityGroups", second_group)]
    )
    assert answer["Status"] in ("Updating", "Ready"), (
        f"the configuration change answered status {answer['Status']!r}"
    )

    def carried():
        ids = _instance_ids(eb, label)
        return [sorted(g["GroupId"] for g in _instance(ec2, i)["SecurityGroups"]) for i in ids]

    _until(lambda: (_describe(eb, label)["Status"], carried()),
           lambda seen: seen[0] == "Ready" and seen[1] == [[second_group]],
           "the environment update moving its instance to the second group", 1100)
    updated = _describe(eb, label)
    assert updated["DateUpdated"] > launched["DateUpdated"], (
        "the environment's DateUpdated did not advance past its launch after the update"
    )
    assert _deployed_value(eb, label, label, _LAUNCH_NS, "SecurityGroups") == second_group, (
        "the deployed SecurityGroups setting is not the second group"
    )

    # Nothing of the environment holds the replaced group any more, so EC2 deletes it at once.
    before_delete = _groups_named_by_id(ec2, vpc, first_group)
    assert before_delete == [first_group], (
        f"the replaced group lists {len(before_delete)} times in its VPC before the delete"
    )
    ec2.delete_security_group(GroupId=first_group)
    _until(lambda: _groups_named_by_id(ec2, vpc, first_group), lambda ids: ids == [],
           "the deleted group leaving its VPC's listing", 120)

    # Terminating takes minutes; it is done here so the teardown that follows stays short.
    now = _instance_ids(eb, label)
    _end(eb, label)
    for instance_id in now:
        final = _until(lambda i=instance_id: _instance(ec2, i)["State"]["Name"],
                       lambda s: s == "terminated", "the environment's instance terminating", 600)
        assert final == "terminated", f"after termination the instance is {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
