"""removed-instance-type-instance-is-replaced-by-a-listed-type."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "removed-instance-type-instance-is-replaced-by-a-listed-type"
GROUP = "environment-instances"
SERVICES = ["ec2", "elasticbeanstalk"]

_INSTANCES_NS = "aws:ec2:instances"
_LAUNCH_NS = "aws:autoscaling:launchconfiguration"
_CANDIDATES = ("t3.micro", "t3.small")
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
    """An IGW-routed VPC with one public subnet in a zone offering both candidate types."""
    marks = [{"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}]

    def spec(kind):
        return [{"ResourceType": kind, "Tags": marks}]

    vpc = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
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

    zone_sets = []
    for itype in _CANDIDATES:
        pages = ec2.get_paginator("describe_instance_type_offerings").paginate(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [itype]}],
        )
        zone_sets.append({o["Location"] for p in pages for o in p["InstanceTypeOfferings"]})
    up = {
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    }
    zones = sorted(up.intersection(*zone_sets))
    assert zones, f"no available zone offers both {_CANDIDATES!r}; available zones {sorted(up)!r}"

    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.61.4.0/24", AvailabilityZone=zones[0],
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
    group = ec2.create_security_group(
        GroupName=f"{label}-node", Description="sim2real environment instances, no ingress",
        VpcId=vpc, TagSpecifications=spec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=group), "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", group), f"the created group id has the shape {group!r}"
    return vpc, subnet, group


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
    """Removing the running instance's type from InstanceTypes terminates that EC2 instance, and the
    replacement EC2 launches for the environment runs the type still listed.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/environments-cfg-autoscaling-configuration-approaches.html
    """
    eb = ctx.client("elasticbeanstalk")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    label = ctx.unique_name("sim2real-xsvc-ebit-")

    vpc, subnet, group = _vpc(ctx, ec2, label)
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
        opt(_INSTANCES_NS, "InstanceTypes", ",".join(_CANDIDATES)),
        opt(_LAUNCH_NS, "IamInstanceProfile", profile),
        opt(_LAUNCH_NS, "DisableDefaultEC2SecurityGroup", "true"),
        opt(_LAUNCH_NS, "SecurityGroups", group),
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

    _settled(eb, label, 1100)
    before = _instance_ids(eb, label)
    assert len(before) == 1, f"a single-instance environment reports {len(before)} instances"
    first = _instance(ec2, before[0])
    first_type = first["InstanceType"]
    assert first_type in _CANDIDATES, (
        f"the environment's instance runs {first_type!r}, not one of the listed {_CANDIDATES!r}"
    )
    kept = next(t for t in _CANDIDATES if t != first_type)

    eb.update_environment(EnvironmentName=label,
                          OptionSettings=[opt(_INSTANCES_NS, "InstanceTypes", kept)])
    _until(lambda: (_describe(eb, label), _instance_ids(eb, label)),
           lambda seen: seen[0]["Status"] == "Ready" and len(seen[1]) == 1
           and seen[1] != before,
           "the environment replacing its instance", 1100)

    assert _deployed_value(eb, label, label, _INSTANCES_NS, "InstanceTypes") == kept, (
        "the deployed InstanceTypes setting does not list only the kept type"
    )
    old_state = _until(lambda: _instance(ec2, first["InstanceId"])["State"]["Name"],
                       lambda s: s == "terminated",
                       "the instance of the removed type terminating", 600)
    assert old_state == "terminated", f"the removed type's instance is {old_state!r}"

    after = _instance_ids(eb, label)
    assert len(after) == 1 and after != before, (
        f"the environment lists {len(after)} instances, replacement={after != before!r}"
    )
    second = _until(lambda: _instance(ec2, after[0]),
                    lambda i: i["State"]["Name"] in ("running", "terminated"),
                    "the replacement instance running", 600)
    assert second["State"]["Name"] == "running", (
        f"the replacement instance is {second['State']['Name']!r}"
    )
    assert second["InstanceType"] == kept, (
        f"the replacement runs {second['InstanceType']!r}; the only listed type is {kept!r}"
    )
    assert second["SubnetId"] == subnet and second["VpcId"] == vpc, (
        "the replacement instance left the configured subnet"
    )

    # Terminating takes minutes; it is done here so the teardown that follows stays short.
    _end(eb, label)
    final = _until(lambda: _instance(ec2, second["InstanceId"])["State"]["Name"],
                   lambda s: s == "terminated", "the replacement instance terminating", 600)
    assert final == "terminated", f"after termination the replacement instance is {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
