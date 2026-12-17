"""dockerrun-bundle-files-land-in-app-current."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dockerrun-bundle-files-land-in-app-current"
GROUP = "environment-instances"
SERVICES = ["ec2", "elasticbeanstalk"]

_IMAGE = (
    "public.ecr.aws/lambda/python:3.12"
    "@sha256:238f6bfd2c1c188aff3955c2f7ceb767fe9da1b3597d84264426a11690fcf2d7"
)
_LAUNCH_NS = "aws:autoscaling:launchconfiguration"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; ``not_found`` codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, label, budget_s):
    """Re-read until ``done(value)``, backing off from 2 s to 20 s; raise when ``budget_s`` ends."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: not reached within {budget_s:.0f}s; last {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _bundle(marker: str) -> bytes:
    """A zip holding a Dockerrun.aws.json v2 that keeps one container alive, beside a marker file."""
    dockerrun = {
        "AWSEBDockerrunVersion": 2,
        "containerDefinitions": [
            {
                "name": "idle",
                "image": _IMAGE,
                "essential": True,
                "memory": 128,
                "entryPoint": ["sleep"],
                "command": ["86400"],
            }
        ],
    }
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("Dockerrun.aws.json", json.dumps(dockerrun))
        archive.writestr("notes/marker.txt", marker + "\n")
    return buffer.getvalue()


def _empty_bucket(s3, bucket):
    """Delete every object version in ``bucket``, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed})
    s3.delete_bucket(Bucket=bucket)


def _role(ctx, iam, name, service, statements):
    """A role ``service`` may assume, holding exactly ``statements`` as one inline policy."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
        ],
    }
    iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name,
        PolicyName="granted",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="granted"), "NoSuchEntity")
    )


def _network(ctx, ec2, name):
    """A VPC with one public subnet and a security group that admits nothing."""
    labels = [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]
    vpc_id = ec2.create_vpc(
        CidrBlock="10.119.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": labels}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(
        VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})
    gateway = ec2.create_internet_gateway(
        TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": labels}]
    )["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_internet_gateway(InternetGatewayId=gateway),
            "InvalidInternetGatewayID.NotFound",
        )
    )
    ec2.attach_internet_gateway(InternetGatewayId=gateway, VpcId=vpc_id)
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.detach_internet_gateway(InternetGatewayId=gateway, VpcId=vpc_id),
            "Gateway.NotAttached",
        )
    )
    zones = sorted(
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": ["t3.small"]}],
        )["InstanceTypeOfferings"]
    )
    assert zones, "no zone in the Region offers t3.small"
    subnet = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.119.4.0/24",
        AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": labels}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    table = ec2.create_route_table(
        VpcId=vpc_id, TagSpecifications=[{"ResourceType": "route-table", "Tags": labels}]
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
    group = ec2.create_security_group(
        GroupName=name,
        Description="sim2real instance with no inbound access",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": labels}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=group), "InvalidGroup.NotFound"))
    return vpc_id, subnet, group


def _environment(eb, name):
    found = eb.describe_environments(EnvironmentNames=[name], IncludeDeleted=True)["Environments"]
    return found[0] if found else None


def _stop_environment(eb, name):
    """Terminate the environment unless it is already gone, then wait for Terminated."""
    env = _environment(eb, name)
    if env is None or env["Status"] == "Terminated":
        return
    if env["Status"] != "Terminating":
        eb.terminate_environment(EnvironmentName=name)
    _wait_for(
        lambda: _environment(eb, name),
        lambda e: e is None or e["Status"] == "Terminated",
        "environment terminating",
        900,
    )


def _invocation(ssm, command_id, instance_id):
    try:
        return ssm.get_command_invocation(CommandId=command_id, InstanceId=instance_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvocationDoesNotExist":
            return None
        raise


@tags("axis:happy-path", "cap:c3", "cap:c4", "plane:control")
def run(ctx) -> None:
    """Files zipped beside a Dockerrun.aws.json v2 are present under /var/app/current on the
    environment's EC2 instance, with the content the bundle carried.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/create_deploy_docker_v2config.html
    """
    ec2 = ctx.client("ec2")
    eb = ctx.client("elasticbeanstalk")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-xsvc-ebd-")
    marker = ctx.unique_name("bundle-marker-")

    bucket = name
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="bundle.zip", Body=_bundle(marker))

    vpc_id, subnet, group = _network(ctx, ec2, name)

    profile = f"{name}-ec2"
    _role(
        ctx,
        iam,
        profile,
        "ec2.amazonaws.com",
        [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": [
                    f"arn:aws:s3:::{bucket}",
                    f"arn:aws:s3:::{bucket}/*",
                    "arn:aws:s3:::elasticbeanstalk-*",
                    "arn:aws:s3:::elasticbeanstalk-*/*",
                ],
            },
            {
                "Effect": "Allow",
                "Action": [
                    "elasticbeanstalk:PutInstanceStatistics",
                    "ecs:DeregisterContainerInstance",
                    "ecs:DiscoverPollEndpoint",
                    "ecs:Poll",
                    "ecs:RegisterContainerInstance",
                    "ecs:StartTask",
                    "ecs:StartTelemetrySession",
                    "ecs:SubmitContainerStateChange",
                    "ecs:SubmitTaskStateChange",
                    "ecs:UpdateContainerInstancesState",
                    "ssm:UpdateInstanceInformation",
                    "ssmmessages:CreateControlChannel",
                    "ssmmessages:CreateDataChannel",
                    "ssmmessages:OpenControlChannel",
                    "ssmmessages:OpenDataChannel",
                    "ec2messages:AcknowledgeMessage",
                    "ec2messages:DeleteMessage",
                    "ec2messages:FailMessage",
                    "ec2messages:GetEndpoint",
                    "ec2messages:GetMessages",
                    "ec2messages:SendReply",
                ],
                "Resource": "*",
            },
        ],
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
    _role(
        ctx,
        iam,
        service_role,
        "elasticbeanstalk.amazonaws.com",
        [
            {
                "Effect": "Allow",
                "Action": [
                    "autoscaling:DescribeAutoScalingGroups",
                    "autoscaling:DescribeAutoScalingInstances",
                    "cloudformation:DescribeStackResource",
                    "cloudformation:DescribeStackResources",
                    "ec2:DescribeInstanceStatus",
                    "ec2:DescribeInstances",
                    "ecs:DescribeClusters",
                    "ecs:DescribeContainerInstances",
                    "ecs:DescribeTasks",
                    "ecs:ListContainerInstances",
                    "ecs:ListTasks",
                ],
                "Resource": "*",
            }
        ],
    )

    stacks = [
        s
        for s in eb.list_available_solution_stacks()["SolutionStacks"]
        if "Amazon Linux 2023" in s and "running ECS" in s
    ]
    assert stacks, "no Amazon Linux 2023 ECS solution stack is offered"

    eb.create_application(ApplicationName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: eb.delete_application(ApplicationName=name, TerminateEnvByForce=True))
    eb.create_application_version(
        ApplicationName=name,
        VersionLabel="bundle-1",
        SourceBundle={"S3Bucket": bucket, "S3Key": "bundle.zip"},
    )

    settings = [
        ("aws:elasticbeanstalk:environment", "EnvironmentType", "SingleInstance"),
        ("aws:elasticbeanstalk:environment", "ServiceRole", service_role),
        ("aws:elasticbeanstalk:healthreporting:system", "SystemType", "basic"),
        ("aws:elasticbeanstalk:managedactions", "ManagedActionsEnabled", "false"),
        (_LAUNCH_NS, "InstanceType", "t3.small"),
        (_LAUNCH_NS, "IamInstanceProfile", profile),
        (_LAUNCH_NS, "DisableDefaultEC2SecurityGroup", "true"),
        (_LAUNCH_NS, "SecurityGroups", group),
        ("aws:ec2:vpc", "VPCId", vpc_id),
        ("aws:ec2:vpc", "Subnets", subnet),
        ("aws:ec2:vpc", "AssociatePublicIpAddress", "true"),
    ]
    options = [{"Namespace": ns, "OptionName": opt, "Value": val} for ns, opt, val in settings]
    # The new role and instance profile can take a few seconds to become visible to the service.
    for attempt in range(8):
        try:
            eb.create_environment(
                ApplicationName=name,
                EnvironmentName=name,
                SolutionStackName=stacks[0],
                VersionLabel="bundle-1",
                OptionSettings=options,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 7:
                raise
            time.sleep(min(3 * 2**attempt, 30))
    ctx.on_cleanup(lambda: _stop_environment(eb, name))

    env = _wait_for(
        lambda: _environment(eb, name),
        lambda e: e is not None and e["Status"] in ("Ready", "Terminated"),
        "environment launching",
        min(1200, max(60, (ctx.time_left() or 1800.0) - 900)),
    )
    assert env["Status"] == "Ready", f"the environment ended {env['Status']!r}, not Ready"
    assert env.get("VersionLabel") == "bundle-1", (
        f"the environment runs version {env.get('VersionLabel')!r}, not the uploaded bundle"
    )

    instances = eb.describe_environment_resources(EnvironmentName=name)["EnvironmentResources"][
        "Instances"
    ]
    assert len(instances) == 1, f"a single-instance environment lists {len(instances)} instances"
    instance_id = instances[0]["Id"]
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), (
        f"the environment's instance id {instance_id!r} is not an EC2 instance id"
    )
    described = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    assert described["SubnetId"] == subnet, "the environment's instance is outside its subnet"

    _wait_for(
        lambda: ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [instance_id]}]
        )["InstanceInformationList"],
        lambda found: [i.get("PingStatus") for i in found] == ["Online"],
        "the instance registering with Systems Manager",
        420,
    )
    command_id = ssm.send_command(
        InstanceIds=[instance_id],
        DocumentName="AWS-RunShellScript",
        Parameters={
            "commands": [
                "cat /var/app/current/notes/marker.txt",
                "test -f /var/app/current/Dockerrun.aws.json && echo dockerrun-present",
            ]
        },
        TimeoutSeconds=60,
    )["Command"]["CommandId"]
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", command_id), (
        f"the command id {command_id!r} is not UUID-shaped"
    )
    result = _wait_for(
        lambda: _invocation(ssm, command_id, instance_id),
        lambda r: r is not None and r["Status"] not in ("Pending", "InProgress", "Delayed"),
        "the file read on the instance finishing",
        180,
    )
    assert result["Status"] == "Success", (
        f"reading /var/app/current ended {result['Status']!r}: {result['StandardErrorContent']!r}"
    )
    lines = result["StandardOutputContent"].splitlines()
    assert lines == [marker, "dockerrun-present"], (
        f"/var/app/current on the instance read {lines!r}, expected the bundle's marker and manifest"
    )

    _stop_environment(eb, name)
    state = _wait_for(
        lambda: ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][
            0
        ]["State"]["Name"],
        lambda s: s == "terminated",
        "the environment's instance terminating",
        420,
    )
    assert state == "terminated", f"after termination the instance is {state!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
