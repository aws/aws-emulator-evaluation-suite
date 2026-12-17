"""enabling-tag-propagation-replaces-the-instance-with-a-tagged-one."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "enabling-tag-propagation-replaces-the-instance-with-a-tagged-one"
GROUP = "tag-propagation"
SERVICES = ["ec2", "elasticbeanstalk"]

_LAUNCH = "aws:autoscaling:launchconfiguration"
_ENVIRONMENT = "aws:elasticbeanstalk:environment"
_TAG_KEY = "sim2real-project"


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
        {"Namespace": _LAUNCH, "OptionName": "LaunchTemplateTagPropagationEnabled",
         "Value": "false"},
        {"Namespace": "aws:ec2:vpc", "OptionName": "VPCId", "Value": vpc},
        {"Namespace": "aws:ec2:vpc", "OptionName": "Subnets", "Value": subnet},
        {"Namespace": "aws:ec2:vpc", "OptionName": "AssociatePublicIpAddress", "Value": "true"},
    ]


def _only_instance(eb, env_name):
    listed = eb.describe_environment_resources(EnvironmentName=env_name)["EnvironmentResources"][
        "Instances"
    ]
    assert len(listed) == 1, f"a single-instance environment lists {len(listed)} instances"
    instance_id = listed[0]["Id"]
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), f"instance id {instance_id!r}"
    return instance_id


def _instance(ec2, instance_id):
    return ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]


def _template_tags(ec2, instance):
    """The tags, per resource type, of the launch template version the instance launched from."""
    labels = {t["Key"]: t["Value"] for t in instance.get("Tags", [])}
    template_id = labels.get("aws:ec2launchtemplate:id")
    version = labels.get("aws:ec2launchtemplate:version")
    assert template_id and re.fullmatch(r"lt-[0-9a-f]{17}", template_id), (
        f"the instance names launch template {template_id!r}"
    )
    assert version and version.isdigit(), f"the instance names template version {version!r}"
    data = ec2.describe_launch_template_versions(
        LaunchTemplateId=template_id, Versions=[version]
    )["LaunchTemplateVersions"][0]["LaunchTemplateData"]
    return {
        s["ResourceType"]: {t["Key"]: t["Value"] for t in s.get("Tags", [])}
        for s in data.get("TagSpecifications", [])
    }


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Turning LaunchTemplateTagPropagationEnabled on replaces the running instance with one launched
    from a template that tags instances and volumes with the environment's tags.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/applications-tagging-resources.launch-templates.html
    """
    eb = ctx.client("elasticbeanstalk")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-ebpr-")
    project = f"pj-{name[-12:]}"

    vpc, subnet, group = _build_network(ctx, ec2, name)
    profile, service = _roles(ctx, iam, name)
    stack = _python_stack(eb)

    eb.create_application(ApplicationName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: eb.delete_application(ApplicationName=name, TerminateEnvByForce=True))
    env_tags = [{"Key": "sim2real", "Value": CHECK}, {"Key": _TAG_KEY, "Value": project}]
    _launch(eb, name, name, stack, _settings(service, profile, group, vpc, subnet), env_tags)
    ctx.on_cleanup(lambda: _shut_down(ctx, eb, name))
    env = _poll(
        ctx,
        lambda: _describe(eb, name),
        lambda e: e is not None and e["Status"] in ("Ready", "Terminated"),
        f"environment {name} to launch",
        1000,
    )
    assert env["Status"] == "Ready", f"the environment ended {env['Status']!r}, not Ready"

    first_id = _only_instance(eb, name)
    first = _instance(ec2, first_id)
    before = _template_tags(ec2, first)
    for kind in ("instance", "volume"):
        assert _TAG_KEY not in before.get(kind, {}), (
            f"with propagation off the template already tags {kind}s with {before.get(kind)!r}"
        )
    first_volumes = [
        v
        for page in ec2.get_paginator("describe_volumes").paginate(
            Filters=[{"Name": "attachment.instance-id", "Values": [first_id]}]
        )
        for v in page["Volumes"]
    ]
    assert first_volumes, "the first instance has no attached volume"
    for volume in first_volumes:
        labels = {t["Key"]: t["Value"] for t in volume.get("Tags", [])}
        assert _TAG_KEY not in labels, (
            f"with propagation off the first instance's volume carries {_TAG_KEY}="
            f"{labels[_TAG_KEY]!r}"
        )

    updated = eb.update_environment(
        EnvironmentName=name,
        OptionSettings=[
            {"Namespace": _LAUNCH, "OptionName": "LaunchTemplateTagPropagationEnabled",
             "Value": "true"}
        ],
    )
    assert updated["Status"] in ("Updating", "Ready"), f"the update answered {updated['Status']!r}"
    env = _poll(
        ctx,
        lambda: _describe(eb, name),
        lambda e: e is not None and e["Status"] in ("Ready", "Terminated"),
        f"environment {name} to finish its update",
        1000,
    )
    assert env["Status"] == "Ready", f"after the update the environment is {env['Status']!r}"
    settings = eb.describe_configuration_settings(ApplicationName=name, EnvironmentName=name)
    applied = [
        o.get("Value")
        for c in settings["ConfigurationSettings"]
        for o in c["OptionSettings"]
        if o["Namespace"] == _LAUNCH and o["OptionName"] == "LaunchTemplateTagPropagationEnabled"
    ]
    assert applied == ["true"], f"the deployed propagation setting reads {applied!r}"

    second_id = _only_instance(eb, name)
    assert second_id != first_id, "the instance was kept, but the change requires a replacement"
    gone = _poll(
        ctx,
        lambda: _instance(ec2, first_id)["State"]["Name"],
        lambda s: s == "terminated",
        "the replaced instance to terminate",
        300,
    )
    assert gone == "terminated", f"the replaced instance is {gone!r}"

    second = _instance(ec2, second_id)
    after = _template_tags(ec2, second)
    for kind in ("instance", "volume"):
        assert after.get(kind, {}).get(_TAG_KEY) == project, (
            f"the new template tags {kind}s with {after.get(kind)!r}, expected {_TAG_KEY}={project!r}"
        )
    volumes = [
        v
        for page in ec2.get_paginator("describe_volumes").paginate(
            Filters=[{"Name": "attachment.instance-id", "Values": [second_id]}]
        )
        for v in page["Volumes"]
    ]
    assert volumes, "the replacement instance has no attached volume"
    for volume in volumes:
        labels = {t["Key"]: t["Value"] for t in volume.get("Tags", [])}
        assert labels.get(_TAG_KEY) == project, (
            f"the replacement's volume carries {_TAG_KEY}={labels.get(_TAG_KEY)!r}"
        )

    # Terminate here, so the teardown that follows stays short.
    _shut_down(ctx, eb, name)
    state = _poll(
        ctx,
        lambda: _instance(ec2, second_id)["State"]["Name"],
        lambda s: s == "terminated",
        "the replacement instance to terminate",
        300,
    )
    assert state == "terminated", f"after termination the instance is {state!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
