"""environment-instances-carry-the-stack-that-launched-them."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "environment-instances-carry-the-stack-that-launched-them"
GROUP = "environment-provisioning"
SERVICES = ["ec2", "elasticbeanstalk"]

_LAUNCH = "aws:autoscaling:launchconfiguration"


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _poll(read, ready, what: str, budget_s: float):
    """Read until ``ready(value)``; the pause grows from 2 s to 15 s. Raises at the deadline."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _env(eb, app, name):
    found = eb.describe_environments(
        ApplicationName=app, EnvironmentNames=[name], IncludeDeleted=True
    )["Environments"]
    return found[0] if found else None


def _end_environment(eb, app, name, budget_s):
    """Terminate the environment if it still runs and wait until it reads Terminated."""
    env = _env(eb, app, name)
    if env is None or env["Status"] == "Terminated":
        return
    if env["Status"] != "Terminating":
        eb.terminate_environment(EnvironmentName=name)
    _poll(
        lambda: _env(eb, app, name),
        lambda e: e is None or e["Status"] == "Terminated",
        "environment termination",
        budget_s,
    )


def _make_role(ctx, iam, role, service, actions, resources):
    """A role ``service`` may assume, holding one inline statement."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                       "Action": "sts:AssumeRole"}],
    }
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    policy = {"Version": "2012-10-17",
              "Statement": [{"Effect": "Allow", "Action": actions, "Resource": resources}]}
    iam.put_role_policy(RoleName=role, PolicyName="access", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="access"), "NoSuchEntity"
    ))


def _public_subnet(ctx, ec2, name, cidr):
    """A VPC whose one subnet routes to an internet gateway, and a group admitting nothing."""
    spec = [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=[{"ResourceType": "vpc", "Tags": spec}])
    vpc_id = vpc["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})
    gw = ec2.create_internet_gateway(
        TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": spec}]
    )["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_internet_gateway(InternetGatewayId=gw), "InvalidInternetGatewayID.NotFound"
    ))
    ec2.attach_internet_gateway(InternetGatewayId=gw, VpcId=vpc_id)
    ctx.on_cleanup(_teardown(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=gw, VpcId=vpc_id),
        "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound",
    ))
    offering = ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": ["t3.micro"]}],
    )["InstanceTypeOfferings"]
    zones = sorted({o["Location"] for o in offering})
    assert zones, "no zone in the region offers t3.micro"
    subnet = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=cidr.replace(".0.0/16", ".8.0/24"), AvailabilityZone=zones[-1],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": spec}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    table = ec2.create_route_table(
        VpcId=vpc_id, TagSpecifications=[{"ResourceType": "route-table", "Tags": spec}]
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_route_table(RouteTableId=table), "InvalidRouteTableID.NotFound"
    ))
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=gw)
    link = ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.disassociate_route_table(AssociationId=link), "InvalidAssociationID.NotFound"
    ))
    group = ec2.create_security_group(
        GroupName=f"{name}-inst", Description="sim2real environment instances, no ingress",
        VpcId=vpc_id, TagSpecifications=[{"ResourceType": "security-group", "Tags": spec}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=group), "InvalidGroup.NotFound"))
    return vpc_id, subnet, group


def _tag_map(items) -> dict:
    return {t["Key"]: t["Value"] for t in items or []}


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An environment's instance is launched by the CloudFormation stack awseb-<environment id>-stack
    and from the environment's launch template, and carries its stack, logical id and group tags;
    terminating it removes the instance and that launch template.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/concepts.concepts.architecture.html
    """
    eb = ctx.client("elasticbeanstalk")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ebstk-")
    left = ctx.time_left()
    left = 1700.0 if left is None else left

    vpc_id, subnet, group = _public_subnet(ctx, ec2, name, "10.64.0.0/16")

    profile = f"{name}-node"
    _make_role(ctx, iam, profile, "ec2.amazonaws.com", ["s3:GetObject", "s3:ListBucket"],
               ["arn:aws:s3:::elasticbeanstalk-*", "arn:aws:s3:::elasticbeanstalk-*/*"])
    iam.create_instance_profile(InstanceProfileName=profile, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_instance_profile(InstanceProfileName=profile), "NoSuchEntity"
    ))
    iam.add_role_to_instance_profile(InstanceProfileName=profile, RoleName=profile)
    ctx.on_cleanup(_teardown(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=profile, RoleName=profile),
        "NoSuchEntity",
    ))
    service = f"{name}-svc"
    _make_role(ctx, iam, service, "elasticbeanstalk.amazonaws.com",
               ["ec2:DescribeInstances", "ec2:DescribeInstanceStatus",
                "autoscaling:DescribeAutoScalingGroups", "cloudformation:DescribeStackResources"],
               "*")

    offered = [
        s for s in eb.list_available_solution_stacks()["SolutionStacks"]
        if s.startswith("64bit Amazon Linux 2023") and s.endswith("running Python 3.12")
    ]
    assert offered, "no Amazon Linux 2023 Python 3.12 solution stack is offered"

    eb.create_application(ApplicationName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: eb.delete_application(ApplicationName=name, TerminateEnvByForce=True))

    settings = [
        ("aws:elasticbeanstalk:environment", "EnvironmentType", "SingleInstance"),
        ("aws:elasticbeanstalk:environment", "ServiceRole", service),
        ("aws:elasticbeanstalk:healthreporting:system", "SystemType", "basic"),
        ("aws:elasticbeanstalk:managedactions", "ManagedActionsEnabled", "false"),
        (_LAUNCH, "IamInstanceProfile", profile),
        (_LAUNCH, "DisableDefaultEC2SecurityGroup", "true"),
        (_LAUNCH, "SecurityGroups", group),
        ("aws:ec2:instances", "InstanceTypes", "t3.micro"),
        ("aws:ec2:vpc", "VPCId", vpc_id),
        ("aws:ec2:vpc", "Subnets", subnet),
        ("aws:ec2:vpc", "AssociatePublicIpAddress", "true"),
    ]
    options = [{"Namespace": n, "OptionName": o, "Value": v} for n, o, v in settings]
    # The new instance profile becomes visible to the service a little after IAM returns.
    env_id = None
    for attempt in range(1, 9):
        try:
            env_id = eb.create_environment(
                ApplicationName=name, EnvironmentName=name, SolutionStackName=offered[0],
                OptionSettings=options, Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["EnvironmentId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 8:
                raise
            time.sleep(min(30.0, 2.0 * 2 ** attempt))
    ctx.on_cleanup(lambda: _end_environment(eb, name, name, 900.0))
    assert re.fullmatch(r"e-[a-z0-9]{10}", env_id or ""), "CreateEnvironment returned no id"

    env = _poll(lambda: _env(eb, name, name),
                lambda e: e is not None and e["Status"] in ("Ready", "Terminated"),
                "environment launch", max(60.0, min(1000.0, left - 700.0)))
    assert env["Status"] == "Ready", f"the environment ended {env['Status']!r}, not Ready"
    assert env["EnvironmentId"] == env_id, "the environment read back under another id"

    stack_name = f"awseb-{env_id}-stack"
    stack_arn = re.compile(
        rf"arn:aws[a-z-]*:cloudformation:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
        rf":stack/{re.escape(stack_name)}/[0-9a-f-]{{36}}"
    )
    resources = eb.describe_environment_resources(EnvironmentId=env_id)["EnvironmentResources"]
    assert len(resources["Instances"]) == 1, (
        f"a single-instance environment lists {len(resources['Instances'])} instances"
    )
    assert len(resources["AutoScalingGroups"]) == 1, (
        f"the environment lists {len(resources['AutoScalingGroups'])} Auto Scaling groups"
    )
    assert len(resources["LaunchTemplates"]) == 1, (
        f"the environment lists {len(resources['LaunchTemplates'])} launch templates"
    )
    instance_id = resources["Instances"][0]["Id"]
    template_id = resources["LaunchTemplates"][0]["Id"]
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), "the listed instance has no instance id"
    assert re.fullmatch(r"lt-[0-9a-f]{17}", template_id), "the listed launch template has no id"

    instance = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    seen = _tag_map(instance.get("Tags"))
    assert seen.get("aws:cloudformation:stack-name") == stack_name, (
        f"the instance's stack-name tag is {seen.get('aws:cloudformation:stack-name')!r}, "
        f"expected awseb-<environment id>-stack"
    )
    assert stack_arn.fullmatch(seen.get("aws:cloudformation:stack-id", "")), (
        "the instance's stack-id tag is not that stack's ARN in this account and region"
    )
    assert seen.get("aws:cloudformation:logical-id") == "AWSEBAutoScalingGroup", (
        f"the instance's logical-id tag is {seen.get('aws:cloudformation:logical-id')!r}"
    )
    assert seen.get("aws:autoscaling:groupName") == resources["AutoScalingGroups"][0]["Name"], (
        "the instance's Auto Scaling group tag differs from the group the environment lists"
    )
    assert seen.get("elasticbeanstalk:environment-id") == env_id, (
        "the instance's environment-id tag is not the environment's id"
    )
    assert seen.get("aws:ec2launchtemplate:id") == template_id, (
        "the instance was not launched from the launch template the environment lists"
    )
    assert instance["VpcId"] == vpc_id and instance["SubnetId"] == subnet, (
        "the instance did not launch in the configured subnet"
    )

    templates = ec2.describe_launch_templates(LaunchTemplateIds=[template_id])["LaunchTemplates"]
    assert len(templates) == 1, f"EC2 describes {len(templates)} launch templates for the id"
    assert templates[0]["LaunchTemplateId"] == template_id, (
        "EC2 describes another launch template than the environment lists"
    )

    _end_environment(eb, name, name, max(60.0, min(900.0, (ctx.time_left() or 900.0) - 120.0)))
    state = _poll(
        lambda: ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0][
            "State"]["Name"],
        lambda s: s == "terminated", "instance termination", 300.0,
    )
    assert state == "terminated", f"the environment's instance is {state!r} after termination"
    unknown = "At least one of the launch templates specified in the request does not exist."
    missing = ("InvalidLaunchTemplateId.NotFound", unknown)
    got = _refusal(lambda: ec2.describe_launch_templates(LaunchTemplateIds=[template_id]))
    assert got == missing, f"reading the removed launch template answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
