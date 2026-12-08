"""worker-http-connections-above-maximum-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "worker-http-connections-above-maximum-rejected"
GROUP = "worker-tier"
SERVICES = ["elasticbeanstalk", "sqs"]

SQSD = "aws:elasticbeanstalk:sqsd"
MAX_CONNECTIONS = 100


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn):
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _assert_above_maximum(op, code, message):
    """The refusal is a ConfigurationValidationException naming the option, 101 and the maximum."""
    head = f"Configuration validation exception: Invalid option value: '{MAX_CONNECTIONS + 1}'"
    tail = f"Value exceeds maximum allowed value: {MAX_CONNECTIONS}"
    assert code == "ConfigurationValidationException", (
        f"{op} with HttpConnections {MAX_CONNECTIONS + 1} must be refused with "
        f"ConfigurationValidationException; got {code!r}: {message!r}")
    assert (message.startswith(head) and message.endswith(tail)
            and "OptionName: 'HttpConnections'" in message), (
        f"{op}'s refusal must name HttpConnections, the value {MAX_CONNECTIONS + 1} and the "
        f"maximum {MAX_CONNECTIONS}; got {message!r}")


def _budget_s(ctx, cap_s):
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _poll(probe, pred, *, timeout_s, interval_s, what, max_interval_s=15.0):
    """Read until ``pred`` holds, backing off from ``interval_s``; raise quoting the last value."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if pred(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached within {timeout_s:.0f}s; last was {last!r}")
        time.sleep(interval_s)
        interval_s = min(interval_s * 1.5, max_interval_s)


def _env_status(eb, name):
    envs = eb.describe_environments(EnvironmentNames=[name], IncludeDeleted=True)["Environments"]
    live = [e for e in envs if e["Status"] != "Terminated"]
    return live[0]["Status"] if live else "Terminated"


def _terminate(eb, name):
    """Terminate the environment if it exists and wait until it is Terminated."""
    if _env_status(eb, name) == "Terminated":
        return
    try:
        eb.terminate_environment(EnvironmentName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidParameterValue":
            raise
    _poll(lambda: _env_status(eb, name), lambda s: s == "Terminated",
          timeout_s=840.0, interval_s=2.0, what=f"environment {name} reaching Terminated")


def _sqsd(eb, app, env):
    settings = eb.describe_configuration_settings(ApplicationName=app, EnvironmentName=env)
    return {o["OptionName"]: o.get("Value")
            for o in settings["ConfigurationSettings"][0]["OptionSettings"]
            if o["Namespace"] == SQSD}


def _network(ctx, ec2, marker):
    """A VPC with one public subnet in an AZ offering t3.micro, so the instance reaches SQS."""
    tag = [{"Key": "sim2real", "Value": marker}, {"Key": "Name", "Value": marker}]
    vpc = ec2.create_vpc(CidrBlock="10.62.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tag}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(
        VpcIds=[vpc], WaiterConfig={"Delay": 1, "MaxAttempts": 60})
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": ["t3.micro"]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available AZ offers t3.micro; offerings were {sorted(offered)!r}"
    igw = ec2.create_internet_gateway(TagSpecifications=[
        {"ResourceType": "internet-gateway", "Tags": tag}])["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw),
                             "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(_teardown(lambda: ec2.detach_internet_gateway(
        InternetGatewayId=igw, VpcId=vpc), "Gateway.NotAttached",
        "InvalidInternetGatewayID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.62.1.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))
    rtb = ec2.create_route_table(VpcId=vpc, TagSpecifications=[
        {"ResourceType": "route-table", "Tags": tag}])["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_route_table(RouteTableId=rtb),
                             "InvalidRouteTableID.NotFound"))
    ec2.create_route(RouteTableId=rtb, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    assoc = ec2.associate_route_table(RouteTableId=rtb, SubnetId=subnet_id)["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.disassociate_route_table(AssociationId=assoc),
                             "InvalidAssociationID.NotFound"))
    return vpc, subnet_id


def _profile(ctx, iam, marker, queue_arn):
    """An instance profile whose inline policy consumes only this check's queue."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role = ctx.unique_name("sim2real-xsvc-wkl-role-")
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": marker}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": queue_arn,
         "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:ChangeMessageVisibility",
                    "sqs:GetQueueAttributes", "sqs:GetQueueUrl", "sqs:SendMessage"]},
        {"Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="worker", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="worker"),
                             "NoSuchEntity"))
    profile = ctx.unique_name("sim2real-xsvc-wkl-prof-")
    iam.create_instance_profile(InstanceProfileName=profile,
                                Tags=[{"Key": "sim2real", "Value": marker}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=profile),
                             "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=profile, RoleName=role)
    ctx.on_cleanup(_teardown(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=profile, RoleName=role), "NoSuchEntity"))
    return profile


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A worker sqsd HttpConnections of 101, one above its maximum, is refused by CreateEnvironment
    and UpdateEnvironment, leaving no environment, the queue unread and the setting unchanged;
    100 launches a Ready worker environment that stores it.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/using-features-managing-env-tiers.html
    """
    eb = ctx.client("elasticbeanstalk")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")
    marker = "eb-worker-sqsd-limit"
    ready_deadline_s = _budget_s(ctx, 1000.0)
    tag = [{"Key": "sim2real", "Value": marker}]

    queue = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-wkl-q-"),
                             tags={"sim2real": marker})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sentinel = "job-" + ctx.unique_name()
    sqs.send_message(QueueUrl=queue, MessageBody=sentinel)

    profile = _profile(ctx, iam, marker, queue_arn)
    vpc, subnet = _network(ctx, ec2, marker)

    app = ctx.unique_name("sim2real-xsvc-wkl-app-")
    eb.create_application(ApplicationName=app, Tags=tag)
    ctx.on_cleanup(_teardown(lambda: eb.delete_application(
        ApplicationName=app, TerminateEnvByForce=True), "InvalidParameterValue"))

    stacks = eb.list_available_solution_stacks()["SolutionStacks"]
    python = [s for s in stacks if "Amazon Linux 2023" in s and "running Python" in s]
    assert python, f"no Amazon Linux 2023 Python solution stack is offered; got {stacks[:10]!r}"

    def options(connections):
        return [
            {"Namespace": SQSD, "OptionName": "WorkerQueueURL", "Value": queue},
            {"Namespace": SQSD, "OptionName": "HttpConnections", "Value": str(connections)},
            {"Namespace": "aws:elasticbeanstalk:environment", "OptionName": "EnvironmentType",
             "Value": "SingleInstance"},
            {"Namespace": "aws:autoscaling:launchconfiguration", "OptionName": "InstanceType",
             "Value": "t3.micro"},
            {"Namespace": "aws:autoscaling:launchconfiguration",
             "OptionName": "IamInstanceProfile", "Value": profile},
            {"Namespace": "aws:ec2:vpc", "OptionName": "VPCId", "Value": vpc},
            {"Namespace": "aws:ec2:vpc", "OptionName": "Subnets", "Value": subnet},
            {"Namespace": "aws:ec2:vpc", "OptionName": "AssociatePublicIpAddress",
             "Value": "true"},
            {"Namespace": "aws:elasticbeanstalk:healthreporting:system",
             "OptionName": "SystemType", "Value": "basic"},
        ]

    env = ctx.unique_name("sim2real-wkl-")

    def create(connections):
        return eb.create_environment(
            ApplicationName=app, EnvironmentName=env, SolutionStackName=python[0],
            Tier={"Name": "Worker", "Type": "SQS/HTTP"}, OptionSettings=options(connections),
            Tags=tag)

    ctx.on_cleanup(lambda: _terminate(eb, env))
    code, message = _error(lambda: create(MAX_CONNECTIONS + 1))
    _assert_above_maximum("CreateEnvironment", code, message)
    envs = eb.describe_environments(ApplicationName=app, IncludeDeleted=True)["Environments"]
    assert envs == [], f"a refused CreateEnvironment must leave no environment; found {envs!r}"
    got = sqs.receive_message(QueueUrl=queue, MaxNumberOfMessages=1, WaitTimeSeconds=5,
                              VisibilityTimeout=0,
                              MessageSystemAttributeNames=["ApproximateReceiveCount"])
    bodies = [(m["Body"], m["Attributes"]["ApproximateReceiveCount"])
              for m in got.get("Messages", [])]
    assert bodies == [(sentinel, "1")], (
        f"the worker queue must hold its one message, never received before; got {bodies!r}")

    # The legal maximum: a new instance profile can be invisible to Elastic Beanstalk briefly.
    for attempt in range(10):
        try:
            create(MAX_CONNECTIONS)
            break
        except ClientError as exc:
            propagating = "profile" in str(exc).lower() or "role" in str(exc).lower()
            if (exc.response["Error"]["Code"] != "InvalidParameterValue" or not propagating
                    or attempt == 9):
                raise
            time.sleep(2 ** min(attempt, 4))
    status = _poll(lambda: _env_status(eb, env), lambda s: s in ("Ready", "Terminated"),
                   timeout_s=ready_deadline_s, interval_s=2.0,
                   what=f"worker environment {env} settling")
    assert status == "Ready", f"the worker environment must reach Ready, it ended {status!r}"
    stored = _sqsd(eb, app, env)
    assert (stored.get("HttpConnections"), stored.get("WorkerQueueURL")) == (
        str(MAX_CONNECTIONS), queue), (
        f"HttpConnections {MAX_CONNECTIONS} and the worker queue must be stored as set; "
        f"the environment reads {stored!r}")

    code, message = _error(lambda: eb.update_environment(
        EnvironmentName=env, OptionSettings=[
            {"Namespace": SQSD, "OptionName": "HttpConnections",
             "Value": str(MAX_CONNECTIONS + 1)}]))
    _assert_above_maximum("UpdateEnvironment", code, message)
    after = _sqsd(eb, app, env)
    assert after.get("HttpConnections") == str(MAX_CONNECTIONS), (
        f"the refused update must leave HttpConnections at {MAX_CONNECTIONS}; it reads {after!r}")
    status = _env_status(eb, env)
    assert status == "Ready", f"the refused update must not start an update; status is {status!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
