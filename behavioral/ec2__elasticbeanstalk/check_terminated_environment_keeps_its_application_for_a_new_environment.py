"""terminated-environment-keeps-its-application-for-a-new-environment."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "terminated-environment-keeps-its-application-for-a-new-environment"
GROUP = "environment-lifecycle"
SERVICES = ["ec2", "elasticbeanstalk"]

_LAUNCH = "aws:autoscaling:launchconfiguration"
_ENVIRONMENT = "aws:elasticbeanstalk:environment"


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


def _settings(service, profile, group, vpc, subnet):
    return [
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


def _ready(ctx, eb, env_name):
    env = _poll(
        ctx,
        lambda: _describe(eb, env_name),
        lambda e: e is not None and e["Status"] in ("Ready", "Terminated"),
        f"environment {env_name} to launch",
        1000,
    )
    assert env["Status"] == "Ready", f"{env_name} ended {env['Status']!r}, not Ready"
    return env


def _only_instance(eb, env_name):
    listed = eb.describe_environment_resources(EnvironmentName=env_name)["EnvironmentResources"][
        "Instances"
    ]
    assert len(listed) == 1, f"a single-instance environment lists {len(listed)} instances"
    instance_id = listed[0]["Id"]
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), f"instance id {instance_id!r}"
    return instance_id


def _state(ec2, instance_id):
    found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    return found[0]["Instances"][0]["State"]["Name"]


def _refusal(call):
    """The (code, message) a call is refused with; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted: {answer!r}")


@tags("axis:happy-path", "cap:c4", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """Terminating an environment terminates its EC2 instance but keeps the application, which then
    launches a new environment on a new instance.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/using-features.terminating.html
    """
    eb = ctx.client("elasticbeanstalk")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    app = ctx.unique_name("sim2real-xsvc-ebrl-")
    first, second = f"{app}-a", f"{app}-b"

    vpc, subnet, group = _build_network(ctx, ec2, app)
    profile, service = _roles(ctx, iam, app)
    stack = _python_stack(eb)
    settings = _settings(service, profile, group, vpc, subnet)
    env_tags = [{"Key": "sim2real", "Value": CHECK}]

    eb.create_application(ApplicationName=app, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: eb.delete_application(ApplicationName=app, TerminateEnvByForce=True))

    _launch(eb, app, first, stack, settings, env_tags)
    ctx.on_cleanup(lambda: _shut_down(ctx, eb, first))
    _ready(ctx, eb, first)
    first_instance = _only_instance(eb, first)
    assert _state(ec2, first_instance) == "running", "the first environment's instance is not running"

    # The same update the terminated environment refuses below is accepted while it runs.
    note = "sim2real description update"
    updated = eb.update_environment(EnvironmentName=first, Description=note)
    assert updated["EnvironmentName"] == first, (
        f"the update answered for {updated['EnvironmentName']!r}, not {first!r}"
    )
    env = _poll(
        ctx,
        lambda: _describe(eb, first),
        lambda e: e["Status"] in ("Ready", "Terminated") and e.get("Description") == note,
        f"environment {first} to settle with the new description",
        600,
    )
    assert env["Status"] == "Ready", f"after the update {first} is {env['Status']!r}"

    _shut_down(ctx, eb, first)
    state = _poll(
        ctx,
        lambda: _state(ec2, first_instance),
        lambda s: s == "terminated",
        "the first environment's instance to terminate",
        300,
    )
    assert state == "terminated", f"after termination the first instance is {state!r}"

    apps = eb.describe_applications(ApplicationNames=[app])["Applications"]
    assert [a["ApplicationName"] for a in apps] == [app], (
        f"after terminating its environment the application lists as {len(apps)} entries"
    )
    live = eb.describe_environments(ApplicationName=app, IncludeDeleted=False)["Environments"]
    assert live == [], f"the application still lists {[e['Status'] for e in live]!r} environments"
    refused = _refusal(
        lambda: eb.update_environment(EnvironmentName=first, Description=note)
    )
    assert refused == (
        "InvalidParameterValue", f"No Environment found for EnvironmentName = '{first}'."
    ), f"an update of the terminated environment answered {refused!r}"

    _launch(eb, app, second, stack, settings, env_tags)
    ctx.on_cleanup(lambda: _shut_down(ctx, eb, second))
    env = _ready(ctx, eb, second)
    assert env["ApplicationName"] == app, f"the new environment belongs to {env['ApplicationName']!r}"
    second_instance = _only_instance(eb, second)
    assert second_instance != first_instance, "the new environment reports the terminated instance"
    assert _state(ec2, second_instance) == "running", "the new environment's instance is not running"
    live = eb.describe_environments(ApplicationName=app, IncludeDeleted=False)["Environments"]
    assert [e["EnvironmentName"] for e in live] == [second], (
        f"the application lists {[e['EnvironmentName'] for e in live]!r}, expected only {second!r}"
    )

    # Terminate here, so the teardown that follows stays short.
    _shut_down(ctx, eb, second)
    state = _poll(
        ctx,
        lambda: _state(ec2, second_instance),
        lambda s: s == "terminated",
        "the second environment's instance to terminate",
        300,
    )
    assert state == "terminated", f"after termination the second instance is {state!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
