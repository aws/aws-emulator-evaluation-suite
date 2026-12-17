"""worker-max-retries-below-minimum-rejected-default-reaches-redrive."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "worker-max-retries-below-minimum-rejected-default-reaches-redrive"
GROUP = "worker-tier"
SERVICES = ["elasticbeanstalk", "sqs"]

SQSD = "aws:elasticbeanstalk:sqsd"
MARK = [{"Key": "sim2real", "Value": "eb-maxretries-floor"}]
SIZE = "t3.micro"
#: The documented default MaxRetries when the option is never set.
DEFAULT_RETRIES = 10
#: The documented minimum MaxRetries.
FLOOR = 1


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """MaxRetries 0, below the minimum of 1, is refused on create and on update; the minimum 1 is
    accepted and unset defaults to 10, each read as the worker queue's redrive maxReceiveCount.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/command-options-general.html
    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/using-features-managing-env-tiers.html
    """
    eb = ctx.client("elasticbeanstalk")
    sqs = ctx.client("sqs")
    vpc, subnet = _make_network(ctx, ctx.client("ec2"))
    profile, service_role = _make_roles(ctx, ctx.client("iam"))

    app = ctx.unique_name("sim2real-ebmr-app-")
    eb.create_application(ApplicationName=app, Tags=MARK)
    ctx.on_cleanup(_teardown(lambda: eb.delete_application(ApplicationName=app),
                             "InvalidParameterValue"))
    platform = _platform(eb)
    base = _base_options(vpc, subnet, profile, service_role)

    zero = [{"Namespace": SQSD, "OptionName": "MaxRetries", "Value": "0"}]
    expected = ("ConfigurationValidationException",
                "Configuration validation exception: Invalid option value: '0' "
                f"(Namespace: '{SQSD}', OptionName: 'MaxRetries'): "
                f"Value is less than minimum allowed value: {FLOOR}")

    refused_env = ctx.unique_name("sim2real-ebmr-")
    got = _refused(ctx, eb, refused_env,
                   lambda: _launch(eb, app, refused_env, platform, base + zero))
    assert got == expected, f"CreateEnvironment with MaxRetries 0 answered {got!r}, want {expected!r}"
    left = eb.describe_environments(ApplicationName=app, EnvironmentNames=[refused_env])[
        "Environments"]
    assert left == [], f"a refused CreateEnvironment left an environment behind: {left!r}"

    # Twin workers launched together: one leaves MaxRetries unset, one sets the minimum.
    env = ctx.unique_name("sim2real-ebmr-")
    floor_env = ctx.unique_name("sim2real-ebmr-")
    _launch(eb, app, env, platform, base)
    launched = [env]
    ctx.on_cleanup(lambda: _terminate(eb, *launched))
    one = [{"Namespace": SQSD, "OptionName": "MaxRetries", "Value": str(FLOOR)}]
    _launch(eb, app, floor_env, platform, base + one)
    launched.append(floor_env)
    _await_status(ctx, eb, env, "Ready", 1200)
    _await_status(ctx, eb, floor_env, "Ready", 1200)

    floor_queues = _queues(eb, floor_env)
    floor_dead = _arn(sqs, floor_queues["WorkerDeadLetterQueue"])
    redrive = _redrive(sqs, floor_queues["WorkerQueue"])
    assert (int(redrive["maxReceiveCount"]), redrive["deadLetterTargetArn"]) == (
        FLOOR, floor_dead), (
        f"MaxRetries {FLOOR} should redrive to the dead-letter queue at {FLOOR}; "
        f"the work queue's redrive policy is {redrive!r}")
    stored = _sqsd_options(eb, app, floor_env)
    assert stored.get("MaxRetries") == str(FLOOR), (
        f"MaxRetries {FLOOR} should read back as set; sqsd options read {stored!r}")

    queues = _queues(eb, env)
    dead_arn = _arn(sqs, queues["WorkerDeadLetterQueue"])
    redrive = _redrive(sqs, queues["WorkerQueue"])
    assert (int(redrive["maxReceiveCount"]), redrive["deadLetterTargetArn"]) == (
        DEFAULT_RETRIES, dead_arn), (
        f"unset MaxRetries should redrive to the dead-letter queue at {DEFAULT_RETRIES}; "
        f"the work queue's redrive policy is {redrive!r}")

    # The same out-of-range value is refused on update, and the queue keeps the default.
    got = _code_and_message(lambda: eb.update_environment(EnvironmentName=env, OptionSettings=zero))
    assert got == expected, f"UpdateEnvironment with MaxRetries 0 answered {got!r}, want {expected!r}"
    status = _env(eb, env)["Status"]
    assert status == "Ready", f"a refused update must not start an update; status is {status!r}"
    stored = _sqsd_options(eb, app, env)
    assert stored.get("MaxRetries", str(DEFAULT_RETRIES)) == str(DEFAULT_RETRIES), (
        f"the refused update must leave MaxRetries at its default; sqsd options read {stored!r}")
    redrive = _redrive(sqs, queues["WorkerQueue"])
    assert (int(redrive["maxReceiveCount"]), redrive["deadLetterTargetArn"]) == (
        DEFAULT_RETRIES, dead_arn), (
        f"the refused update must leave the redrive policy as it was; it reads {redrive!r}")


def _queues(eb, env):
    queues = {q["Name"]: q["URL"] for q in eb.describe_environment_resources(
        EnvironmentName=env)["EnvironmentResources"]["Queues"]}
    assert set(queues) == {"WorkerQueue", "WorkerDeadLetterQueue"}, (
        f"the worker should own a work queue and a dead-letter queue; it lists {queues!r}")
    return queues


def _arn(sqs, url):
    return sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]


def _redrive(sqs, url):
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["RedrivePolicy"])["Attributes"]
    assert "RedrivePolicy" in attrs, f"the work queue carries no redrive policy: {attrs!r}"
    return json.loads(attrs["RedrivePolicy"])


def _sqsd_options(eb, app, env):
    settings = eb.describe_configuration_settings(ApplicationName=app, EnvironmentName=env)[
        "ConfigurationSettings"][0]["OptionSettings"]
    return {o["OptionName"]: o.get("Value") for o in settings if o["Namespace"] == SQSD}


def _code_and_message(call):
    """(code, message) of the refused call; an accepted call raises naming its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _refused(ctx, eb, name, call):
    """Like ``_code_and_message`` for a create: an accepted environment is torn down first."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    ctx.on_cleanup(lambda: _terminate(eb, name))
    raise AssertionError(f"CreateEnvironment was expected to be refused but returned {answer!r}")


def _base_options(vpc, subnet, profile, service_role):
    def o(ns, name, value):
        return {"Namespace": ns, "OptionName": name, "Value": value}

    return [
        o("aws:ec2:vpc", "VPCId", vpc),
        o("aws:ec2:vpc", "Subnets", subnet),
        o("aws:ec2:vpc", "AssociatePublicIpAddress", "true"),
        o("aws:autoscaling:launchconfiguration", "InstanceType", SIZE),
        o("aws:autoscaling:launchconfiguration", "IamInstanceProfile", profile),
        o("aws:autoscaling:launchconfiguration", "DisableIMDSv1", "true"),
        o("aws:elasticbeanstalk:environment", "EnvironmentType", "SingleInstance"),
        o("aws:elasticbeanstalk:environment", "ServiceRole", service_role),
        o("aws:elasticbeanstalk:healthreporting:system", "SystemType", "basic"),
    ]


def _platform(eb):
    stacks = eb.list_available_solution_stacks()["SolutionStacks"]
    found = [s for s in stacks if "Amazon Linux 2023" in s and "running Python" in s]
    assert found, f"no Amazon Linux 2023 Python solution stack among {len(stacks)} offered"
    return found[0]


def _launch(eb, app, name, platform, options):
    """CreateEnvironment; a just-created instance profile may be unknown for a few seconds."""
    for attempt in range(8):
        try:
            return eb.create_environment(
                ApplicationName=app, EnvironmentName=name, SolutionStackName=platform,
                Tier={"Name": "Worker", "Type": "SQS/HTTP"}, OptionSettings=options, Tags=MARK)
        except ClientError as exc:
            text = exc.response["Error"].get("Message", "").lower()
            if attempt == 7 or "instance profile" not in text:
                raise
            time.sleep(min(20, 2 ** attempt))
    raise AssertionError("CreateEnvironment never returned")


def _env(eb, name):
    found = eb.describe_environments(EnvironmentNames=[name], IncludeDeleted=True)["Environments"]
    assert found, f"no environment named as created is described ({len(found)} found)"
    return found[0]


def _await_status(ctx, eb, name, status, budget_s):
    left = ctx.time_left()
    budget = budget_s if left is None else max(30.0, min(budget_s, left - 240))
    deadline = time.monotonic() + budget
    pause = 2.0
    while True:
        env = _env(eb, name)
        if env["Status"] == status:
            return env
        if env["Status"] in ("Terminated", "Terminating") or time.monotonic() > deadline:
            events = eb.describe_events(EnvironmentName=name, MaxRecords=6)["Events"]
            raise AssertionError(f"environment did not reach {status}: {env['Status']!r}, "
                                 f"health {env.get('Health')!r}, events "
                                 f"{[e['Message'] for e in events]!r}")
        time.sleep(pause)
        pause = min(15.0, pause * 1.5)


def _terminate(eb, *names):
    """Terminate each environment once its launch or update settles, then wait for Terminated."""
    deadline = time.monotonic() + 900
    asked = set()
    pause = 2.0
    while time.monotonic() < deadline:
        found = {e["EnvironmentName"]: e["Status"] for e in eb.describe_environments(
            EnvironmentNames=list(names), IncludeDeleted=True)["Environments"]
            if e["Status"] != "Terminated"}
        if not found:
            return
        for name, status in found.items():
            if status == "Ready" and name not in asked:
                eb.terminate_environment(EnvironmentName=name)
                asked.add(name)
        time.sleep(pause)
        pause = min(15.0, pause * 1.5)
    raise AssertionError(f"{len(names)} environment(s) were still not terminated after 900s")


def _make_network(ctx, ec2):
    """A VPC with one public subnet in a zone that offers the instance size."""
    def spec(kind):
        return [{"ResourceType": kind, "Tags": MARK}]

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [SIZE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {SIZE}; offered in {sorted(offered)!r}"

    vpc = ec2.create_vpc(CidrBlock="10.86.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    gateway = ec2.create_internet_gateway(TagSpecifications=spec("internet-gateway"))[
        "InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=gateway),
                             "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=gateway, VpcId=vpc)
    ctx.on_cleanup(_teardown(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=gateway, VpcId=vpc),
        "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.86.4.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _drop_subnet(ec2, subnet))
    table = ec2.create_route_table(VpcId=vpc, TagSpecifications=spec("route-table"))[
        "RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_route_table(RouteTableId=table),
                             "InvalidRouteTableID.NotFound"))
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=gateway)
    link = ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.disassociate_route_table(AssociationId=link),
                             "InvalidAssociationID.NotFound"))
    return vpc, subnet


def _drop_subnet(ec2, subnet):
    """Delete the subnet, waiting out interfaces the terminated environment still detaches."""
    for attempt in range(10):
        try:
            ec2.delete_subnet(SubnetId=subnet)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSubnetID.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(min(30, 2 ** attempt))


def _make_roles(ctx, iam):
    """The instance profile and the service role, each with an inline policy of its own."""
    def trust(principal):
        return json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]})

    instance_policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Resource": f"arn:aws:sqs:{ctx.region}:{ctx.account}:awseb-*",
         "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:ChangeMessageVisibility",
                    "sqs:GetQueueAttributes", "sqs:GetQueueUrl", "sqs:SendMessage"]},
        {"Effect": "Allow", "Resource": ["arn:aws:s3:::elasticbeanstalk-*",
                                         "arn:aws:s3:::elasticbeanstalk-*/*"],
         "Action": ["s3:GetObject", "s3:ListBucket"]},
        {"Effect": "Allow", "Resource": "*",
         "Action": ["cloudwatch:PutMetricData", "cloudformation:DescribeStackResource",
                    "cloudformation:DescribeStackResources",
                    "elasticbeanstalk:PutInstanceStatistics"]},
    ]}
    service_policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Resource": "*",
        "Action": ["ec2:DescribeInstances", "ec2:DescribeInstanceStatus",
                   "autoscaling:DescribeAutoScalingGroups", "autoscaling:DescribeScalingActivities",
                   "cloudformation:DescribeStacks", "cloudformation:DescribeStackResources",
                   "sqs:GetQueueAttributes", "sqs:GetQueueUrl"]}]}

    def role(prefix, principal, policy):
        name = ctx.unique_name(prefix)
        arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust(principal),
                              Tags=MARK)["Role"]["Arn"]
        ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
        iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
        ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"),
                                 "NoSuchEntity"))
        return name, arn

    instance_role, _ = role("sim2real-ebmr-inst-", "ec2.amazonaws.com", instance_policy)
    _, service_arn = role("sim2real-ebmr-svc-", "elasticbeanstalk.amazonaws.com", service_policy)
    profile = ctx.unique_name("sim2real-ebmr-prof-")
    iam.create_instance_profile(InstanceProfileName=profile, Tags=MARK)
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=profile),
                             "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=profile, RoleName=instance_role)
    ctx.on_cleanup(_teardown(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=profile, RoleName=instance_role), "NoSuchEntity"))
    return profile, service_arn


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


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
