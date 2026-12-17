"""spot-enabled-single-instance-group-runs-spot-with-rebalancing."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "spot-enabled-single-instance-group-runs-spot-with-rebalancing"
GROUP = "spot-instances"
SERVICES = ["ec2", "elasticbeanstalk"]

_ASG = "aws:autoscaling:asg"
_INST = "aws:ec2:instances"
_TYPE = "t3.micro"
_CIDR = "10.72.0.0/16"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _released(undo, *not_found: str):
    """Like ``_teardown``, but waits out a DependencyViolation while an ENI is still released."""

    def run_undo() -> None:
        for attempt in range(8):
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code in not_found:
                    return
                if code != "DependencyViolation" or attempt == 7:
                    raise
            time.sleep(min(2 * 2**attempt, 20))

    return run_undo


def _shaped(value, prefix):
    """Assert ``value`` is an EC2 id of the documented ``<prefix>-<hex>`` form."""
    assert isinstance(value, str) and re.fullmatch(rf"{prefix}-[0-9a-f]+", value), (
        f"{value!r} is not a {prefix}- id"
    )
    return value


def _poll(read, ok, label, budget_s):
    """Read until ``ok(value)``; reads first, then backs off from 2 s up to 15 s."""
    end = time.monotonic() + budget_s
    gap = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= end:
            raise AssertionError(f"{label}: not reached within {budget_s}s, last read {value!r}")
        time.sleep(gap)
        gap = min(gap * 1.5, 15.0)


def _budget(ctx, want):
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 120))


def _build_network(ctx, ec2, label):
    """VPC, internet gateway, one routed subnet in a zone offering the type, a no-ingress group."""
    tagset = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": label}]

    def spec(kind):
        return [{"ResourceType": kind, "Tags": tagset}]

    vpc = ec2.create_vpc(CidrBlock=_CIDR, TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_released(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    _shaped(vpc, "vpc")
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    gw = ec2.create_internet_gateway(TagSpecifications=spec("internet-gateway"))[
        "InternetGateway"
    ]["InternetGatewayId"]
    ctx.on_cleanup(
        _released(
            lambda: ec2.delete_internet_gateway(InternetGatewayId=gw),
            "InvalidInternetGatewayID.NotFound",
        )
    )
    _shaped(gw, "igw")
    ec2.attach_internet_gateway(InternetGatewayId=gw, VpcId=vpc)
    ctx.on_cleanup(
        _released(
            lambda: ec2.detach_internet_gateway(InternetGatewayId=gw, VpcId=vpc),
            "Gateway.NotAttached",
            "InvalidInternetGatewayID.NotFound",
        )
    )

    offering = ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
    )["InstanceTypeOfferings"]
    offered = {o["Location"] for o in offering}
    live = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}]
    )["AvailabilityZones"]
    zones = sorted(z["ZoneName"] for z in live if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offered in {sorted(offered)!r}"

    subnet = ec2.create_subnet(
        VpcId=vpc,
        CidrBlock="10.72.4.0/24",
        AvailabilityZone=zones[0],
        TagSpecifications=spec("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_released(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    _shaped(subnet, "subnet")
    table = ec2.create_route_table(VpcId=vpc, TagSpecifications=spec("route-table"))[
        "RouteTable"
    ]["RouteTableId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_route_table(RouteTableId=table), "InvalidRouteTableID.NotFound"
        )
    )
    _shaped(table, "rtb")
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=gw)
    link = ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.disassociate_route_table(AssociationId=link),
            "InvalidAssociationID.NotFound",
        )
    )
    _shaped(link, "rtbassoc")

    group = ec2.create_security_group(
        GroupName=label,
        Description="sim2real no-ingress group for an environment instance",
        VpcId=vpc,
        TagSpecifications=spec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(
        _released(lambda: ec2.delete_security_group(GroupId=group), "InvalidGroup.NotFound")
    )
    _shaped(group, "sg")
    return vpc, subnet, group


def _make_role(ctx, iam, role, service, actions, resources):
    """A role ``service`` may assume, holding one inline statement."""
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
    body = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": resources}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="permissions", PolicyDocument=json.dumps(body))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role, PolicyName="permissions"),
            "NoSuchEntity",
        )
    )


def _env(eb, name):
    found = eb.describe_environments(EnvironmentNames=[name], IncludeDeleted=True)["Environments"]
    return found[0] if found else None


def _settle(eb, name, budget_s):
    """Poll the environment until it leaves every in-progress status."""
    return _poll(
        lambda: _env(eb, name),
        lambda e: e is not None and e["Status"] in ("Ready", "Terminated"),
        f"environment {name} settling",
        budget_s,
    )


def _shut_down(eb, name, budget_s):
    """Terminate the environment if it still runs, and wait for Terminated."""
    env = _env(eb, name)
    if env is None or env["Status"] == "Terminated":
        return
    if env["Status"] != "Terminating":
        eb.terminate_environment(EnvironmentName=name)
    _poll(
        lambda: _env(eb, name),
        lambda e: e is None or e["Status"] == "Terminated",
        f"environment {name} terminating",
        budget_s,
    )


def _option(eb, app, env, namespace, option):
    """The deployed configuration's value for one option."""
    configs = eb.describe_configuration_settings(ApplicationName=app, EnvironmentName=env)[
        "ConfigurationSettings"
    ]
    live = [c for c in configs if c.get("DeploymentStatus") == "deployed"]
    assert len(live) == 1, f"deployment statuses were {[c.get('DeploymentStatus') for c in configs]!r}"
    values = [
        o.get("Value")
        for o in live[0]["OptionSettings"]
        if o["Namespace"] == namespace and o["OptionName"] == option
    ]
    assert len(values) == 1, f"{namespace} {option} appears {len(values)} times"
    return values[0]


def _group(eb, asg, env):
    """The environment's one Auto Scaling group, as Auto Scaling describes it."""
    groups = eb.describe_environment_resources(EnvironmentName=env)["EnvironmentResources"][
        "AutoScalingGroups"
    ]
    assert len(groups) == 1, f"the environment lists {len(groups)} Auto Scaling groups"
    named = groups[0].get("Name")
    assert isinstance(named, str) and named, f"the environment's group name is {named!r}"
    found = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[named])["AutoScalingGroups"]
    assert len(found) == 1, f"Auto Scaling describes {len(found)} groups for the environment's"
    assert found[0]["AutoScalingGroupName"] == named, (
        f"Auto Scaling describes {found[0]['AutoScalingGroupName']!r} for {named!r}"
    )
    return found[0]


def _lifecycles(ec2, group):
    """Map each in-service instance of the group to its EC2 lifecycle ('on-demand' when unset)."""
    ids = [
        _shaped(i["InstanceId"], "i")
        for i in group["Instances"]
        if i["LifecycleState"] == "InService"
    ]
    if not ids:
        return {}
    out = {}
    for res in ec2.describe_instances(InstanceIds=ids)["Reservations"]:
        for inst in res["Instances"]:
            if inst["State"]["Name"] == "running":
                out[inst["InstanceId"]] = inst.get("InstanceLifecycle", "on-demand")
    return out


@tags(
    "axis:happy-path",
    "cap:c4",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """With EnableSpot and EnableCapacityRebalancing true, a single-instance environment's group has
    Capacity Rebalancing, an all-Spot instances distribution over its types, and a Spot instance.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/environments-cfg-autoscaling-configuration-approaches.html
    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/command-options-general.html
    """
    eb = ctx.client("elasticbeanstalk")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    asg = ctx.client("autoscaling")
    name = ctx.unique_name("sim2real-xsvc-ebspoton-")

    vpc, subnet, group_id = _build_network(ctx, ec2, name)

    profile = f"{name}-node"
    _make_role(
        ctx,
        iam,
        profile,
        "ec2.amazonaws.com",
        ["s3:Get*", "s3:List*", "s3:PutObject", "elasticbeanstalk:PutInstanceStatistics"],
        ["arn:aws:s3:::elasticbeanstalk-*", "arn:aws:s3:::elasticbeanstalk-*/*",
         f"arn:aws:elasticbeanstalk:{ctx.region}:{ctx.account}:*"],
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
    service_role = f"{name}-svc"
    _make_role(
        ctx,
        iam,
        service_role,
        "elasticbeanstalk.amazonaws.com",
        [
            "autoscaling:DescribeAutoScalingGroups",
            "autoscaling:DescribeAutoScalingInstances",
            "cloudformation:DescribeStackResource",
            "cloudformation:DescribeStackResources",
            "ec2:DescribeInstanceStatus",
            "ec2:DescribeInstances",
        ],
        "*",
    )

    stacks = eb.list_available_solution_stacks()["SolutionStacks"]
    python = sorted(s for s in stacks if "Amazon Linux 2023" in s and "running Python" in s)
    assert python, f"none of the {len(stacks)} solution stacks is an Amazon Linux 2023 Python one"

    eb.create_application(ApplicationName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(
        _teardown(
            lambda: eb.delete_application(ApplicationName=name, TerminateEnvByForce=True),
            "InvalidParameterValue",
        )
    )

    settings = [
        ("aws:elasticbeanstalk:environment", "EnvironmentType", "SingleInstance"),
        ("aws:elasticbeanstalk:environment", "ServiceRole", service_role),
        ("aws:elasticbeanstalk:healthreporting:system", "SystemType", "basic"),
        ("aws:elasticbeanstalk:managedactions", "ManagedActionsEnabled", "false"),
        ("aws:autoscaling:launchconfiguration", "IamInstanceProfile", profile),
        ("aws:autoscaling:launchconfiguration", "DisableDefaultEC2SecurityGroup", "true"),
        ("aws:autoscaling:launchconfiguration", "SecurityGroups", group_id),
        ("aws:ec2:vpc", "VPCId", vpc),
        ("aws:ec2:vpc", "Subnets", subnet),
        ("aws:ec2:vpc", "AssociatePublicIpAddress", "true"),
        (_INST, "InstanceTypes", _TYPE),
        (_INST, "EnableSpot", "true"),
        (_ASG, "EnableCapacityRebalancing", "true"),
    ]
    options = [{"Namespace": n, "OptionName": o, "Value": v} for n, o, v in settings]
    # The new instance profile and roles become visible to the service a little later.
    for attempt in range(8):
        try:
            eb.create_environment(
                ApplicationName=name,
                EnvironmentName=name,
                SolutionStackName=python[-1],
                OptionSettings=options,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 7:
                raise
            time.sleep(min(2 * 2**attempt, 20))
    ctx.on_cleanup(lambda: _shut_down(eb, name, 900))

    env = _settle(eb, name, _budget(ctx, 900))
    assert env["Status"] == "Ready", f"the environment launched to {env['Status']!r}"
    assert _option(eb, name, name, _ASG, "EnableCapacityRebalancing") == "true", (
        "the deployed configuration does not hold EnableCapacityRebalancing true"
    )

    assert _option(eb, name, name, _INST, "EnableSpot") == "true", (
        "the deployed configuration does not hold EnableSpot true"
    )
    group = _group(eb, asg, name)
    assert group["CapacityRebalance"] is True, (
        f"with Spot on the group's CapacityRebalance is {group['CapacityRebalance']!r}"
    )
    policy = group.get("MixedInstancesPolicy")
    assert policy is not None, f"with Spot on the group has no mixed instances policy: {group!r}"
    spread = policy.get("InstancesDistribution", {})
    on_demand = (spread.get("OnDemandBaseCapacity"), spread.get("OnDemandPercentageAboveBaseCapacity"))
    assert on_demand == (0, 0), f"with Spot on the group's instances distribution is {spread!r}"
    overrides = [o.get("InstanceType") for o in policy["LaunchTemplate"].get("Overrides", [])]
    assert overrides == [_TYPE], f"the mixed instances policy overrides name {overrides!r}"
    running = _poll(
        lambda: _lifecycles(ec2, _group(eb, asg, name)), bool, "an in-service instance", 300
    )
    assert set(running.values()) == {"spot"}, f"with Spot on the instances run as {running!r}"
    types = [
        i["InstanceType"]
        for r in ec2.describe_instances(InstanceIds=list(running))["Reservations"]
        for i in r["Instances"]
    ]
    assert types == [_TYPE], f"the Spot instance runs as types {types!r}"

    # Terminating takes minutes; done here so the registered teardown has little left to do.
    _shut_down(eb, name, _budget(ctx, 900))
    gone = _poll(
        lambda: [
            i["State"]["Name"]
            for r in ec2.describe_instances(InstanceIds=list(running))["Reservations"]
            for i in r["Instances"]
        ],
        lambda states: bool(states) and set(states) == {"terminated"},
        "the instance terminating",
        _budget(ctx, 300),
    )
    assert set(gone) == {"terminated"}, f"after termination the instance states are {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
