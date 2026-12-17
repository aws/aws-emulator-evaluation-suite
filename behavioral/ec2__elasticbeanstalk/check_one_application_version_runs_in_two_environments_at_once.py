"""one-application-version-runs-in-two-environments-at-once."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "one-application-version-runs-in-two-environments-at-once"
GROUP = "application-versions"
SERVICES = ["ec2", "elasticbeanstalk"]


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


def _wait_for(read, finished, label, budget_s):
    """Read until ``finished(value)``; pauses start at 2 s and double up to 15 s."""
    stop = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if finished(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: not reached in {budget_s:.0f}s, last read {value!r}")
        time.sleep(pause)
        pause = min(15.0, pause * 2)


def _trusted_role(ctx, iam, role_name, service, actions):
    """A role ``service`` may assume, carrying one inline Allow of ``actions`` on any resource."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
        ],
    }
    iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    permissions = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}],
    }
    iam.put_role_policy(
        RoleName=role_name, PolicyName="permissions", PolicyDocument=json.dumps(permissions)
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="permissions"),
            "NoSuchEntity",
        )
    )


def _public_subnet(ctx, ec2, label):
    """A VPC whose single subnet routes to an internet gateway, in a zone offering t3.micro."""
    marks = [{"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}]
    vpc = ec2.create_vpc(
        CidrBlock="10.63.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": marks}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(
        VpcIds=[vpc], WaiterConfig={"Delay": 1, "MaxAttempts": 90}
    )
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})

    gateway = ec2.create_internet_gateway(
        TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": marks}]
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

    offering_zones = {
        row["Location"]
        for row in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": ["t3.micro"]}],
        )["InstanceTypeOfferings"]
    }
    usable = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offering_zones
    )
    assert usable, f"no available zone offers t3.micro: offerings {sorted(offering_zones)!r}"
    subnet = ec2.create_subnet(
        VpcId=vpc,
        CidrBlock="10.63.4.0/24",
        AvailabilityZone=usable[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": marks}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))

    table = ec2.create_route_table(
        VpcId=vpc, TagSpecifications=[{"ResourceType": "route-table", "Tags": marks}]
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_route_table(RouteTableId=table), "InvalidRouteTableID.NotFound")
    )
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=gateway)
    link = ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.disassociate_route_table(AssociationId=link),
            "InvalidAssociationID.NotFound",
        )
    )
    fence = ec2.create_security_group(
        GroupName=f"{label}-fence",
        Description="sim2real instance group with no ingress",
        VpcId=vpc,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": marks}],
    )["GroupId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_security_group(GroupId=fence), "InvalidGroup.NotFound")
    )
    return vpc, subnet, fence


def _env_status(eb, env_name):
    rows = eb.describe_environments(EnvironmentNames=[env_name], IncludeDeleted=True)[
        "Environments"
    ]
    return rows[0]["Status"] if rows else None


def _terminate_and_wait(eb, env_name):
    """Terminate the environment if it still runs, then read until it is Terminated."""
    status = _env_status(eb, env_name)
    if status in (None, "Terminated"):
        return
    if status != "Terminating":
        eb.terminate_environment(EnvironmentName=env_name)
    _wait_for(
        lambda: _env_status(eb, env_name),
        lambda s: s in (None, "Terminated"),
        f"environment {env_name} terminating",
        900,
    )


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """One application version deploys into two environments at the same time: each runs it as its
    single VersionLabel on its own EC2 instance, and the version's environment read lists both.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/concepts.html
    """
    eb = ctx.client("elasticbeanstalk")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    app = ctx.unique_name("sim2real-ebver-")

    vpc, subnet, fence = _public_subnet(ctx, ec2, app)

    profile = f"{app}-node"
    _trusted_role(ctx, iam, profile, "ec2.amazonaws.com", ["elasticbeanstalk:PutInstanceStatistics"])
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
    operator = f"{app}-ops"
    _trusted_role(
        ctx,
        iam,
        operator,
        "elasticbeanstalk.amazonaws.com",
        [
            "ec2:DescribeInstances",
            "ec2:DescribeInstanceStatus",
            "autoscaling:DescribeAutoScalingGroups",
            "autoscaling:DescribeAutoScalingInstances",
            "cloudformation:DescribeStackResources",
            "cloudformation:DescribeStackResource",
        ],
    )

    python_stacks = [
        s
        for s in eb.list_available_solution_stacks()["SolutionStacks"]
        if s.startswith("64bit Amazon Linux 2023") and " running Python " in s
    ]
    assert python_stacks, "the solution stack list holds no Amazon Linux 2023 Python platform"

    eb.create_application(ApplicationName=app, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(
        _teardown(
            lambda: eb.delete_application(ApplicationName=app, TerminateEnvByForce=True),
            "InvalidParameterValue",
        )
    )
    label = "shared-v1"
    # Without a source bundle the version carries the platform's sample application.
    version = eb.create_application_version(
        ApplicationName=app, VersionLabel=label, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["ApplicationVersion"]
    ctx.on_cleanup(
        _teardown(
            lambda: eb.delete_application_version(
                ApplicationName=app, VersionLabel=label, DeleteSourceBundle=False
            ),
            "InvalidParameterValue",
        )
    )
    assert version["VersionLabel"] == label, f"the version came back as {version!r}"

    settings = [
        ("aws:elasticbeanstalk:environment", "EnvironmentType", "SingleInstance"),
        ("aws:elasticbeanstalk:environment", "ServiceRole", operator),
        ("aws:elasticbeanstalk:healthreporting:system", "SystemType", "basic"),
        ("aws:elasticbeanstalk:managedactions", "ManagedActionsEnabled", "false"),
        ("aws:autoscaling:launchconfiguration", "InstanceType", "t3.micro"),
        ("aws:autoscaling:launchconfiguration", "IamInstanceProfile", profile),
        ("aws:autoscaling:launchconfiguration", "DisableDefaultEC2SecurityGroup", "true"),
        ("aws:autoscaling:launchconfiguration", "SecurityGroups", fence),
        ("aws:ec2:vpc", "VPCId", vpc),
        ("aws:ec2:vpc", "Subnets", subnet),
    ]
    option_settings = [
        {"Namespace": ns, "OptionName": opt, "Value": val} for ns, opt, val in settings
    ]
    env_names = [f"{app}-a", f"{app}-b"]
    for env_name in env_names:
        # A just-created instance profile and role become visible to the service after a delay.
        for attempt in range(1, 9):
            try:
                eb.create_environment(
                    ApplicationName=app,
                    EnvironmentName=env_name,
                    VersionLabel=label,
                    SolutionStackName=python_stacks[0],
                    OptionSettings=option_settings,
                    Tags=[{"Key": "sim2real", "Value": CHECK}],
                )
                break
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 8:
                    raise
                time.sleep(min(20, 2 * attempt))
        ctx.on_cleanup(lambda n=env_name: _terminate_and_wait(eb, n))

    for env_name in env_names:
        status = _wait_for(
            lambda n=env_name: _env_status(eb, n),
            lambda s: s in ("Ready", "Terminated"),
            f"environment {env_name} launching",
            1000,
        )
        assert status == "Ready", f"environment {env_name} settled as {status!r}, not Ready"

    described = {
        e["EnvironmentName"]: e
        for e in eb.describe_environments(ApplicationName=app, VersionLabel=label)["Environments"]
        if e["Status"] == "Ready"
    }
    assert sorted(described) == env_names, (
        f"Ready environments running {label!r}: {sorted(described)!r}, expected {env_names!r}"
    )
    labels = {n: described[n].get("VersionLabel") for n in env_names}
    assert labels == {n: label for n in env_names}, f"VersionLabel per environment: {labels!r}"

    hosts = {}
    for env_name in env_names:
        resources = eb.describe_environment_resources(EnvironmentName=env_name)[
            "EnvironmentResources"
        ]
        ids = [i["Id"] for i in resources["Instances"]]
        assert len(ids) == 1, f"single-instance environment {env_name} lists {ids!r}"
        assert re.fullmatch(r"i-[0-9a-f]{8,17}", ids[0]), f"instance id shape: {ids[0]!r}"
        hosts[env_name] = ids[0]
    assert len(set(hosts.values())) == 2, "the two environments report the same EC2 instance"

    reservations = ec2.describe_instances(InstanceIds=list(hosts.values()))["Reservations"]
    by_id = {i["InstanceId"]: i for r in reservations for i in r["Instances"]}
    for env_name, instance_id in hosts.items():
        instance = by_id.get(instance_id)
        assert instance is not None, f"EC2 does not describe the instance of {env_name}"
        assert instance["State"]["Name"] == "running", (
            f"the instance of {env_name} is {instance['State']['Name']!r}, not running"
        )
        owner = {t["Key"]: t["Value"] for t in instance.get("Tags", [])}.get(
            "elasticbeanstalk:environment-name"
        )
        assert owner == env_name, (
            f"the instance of {env_name} is tagged for environment {owner!r}"
        )

    for env_name in env_names:
        _terminate_and_wait(eb, env_name)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
