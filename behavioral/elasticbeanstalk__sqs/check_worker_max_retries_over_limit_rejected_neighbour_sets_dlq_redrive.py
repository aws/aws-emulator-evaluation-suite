"""worker-max-retries-over-limit-rejected-neighbour-sets-dlq-redrive."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "worker-max-retries-over-limit-rejected-neighbour-sets-dlq-redrive"
GROUP = "cross-service"
SERVICES = ["elasticbeanstalk", "sqs"]

_LAUNCH_WAIT_S = 1200
_TERMINATE_WAIT_S = 900
_QUEUE_GONE_WAIT_S = 180
_CLEANUP_WAIT_S = 840
_INSTANCE_TYPE = "t3.micro"
_SQSD = "aws:elasticbeanstalk:sqsd"
_TAG = [{"Key": "sim2real", "Value": "worker-dlq-redrive"}]


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A worker environment refuses MaxRetries 101; at 100 the SQS queue it creates redrives to the
    dead-letter queue it also creates with maxReceiveCount 100, and terminating the environment
    deletes both queues.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/using-features-managing-env-tiers.html
    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/command-options-general.html
    """
    eb = ctx.client("elasticbeanstalk")
    sqs = ctx.client("sqs")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")

    vpc_id, subnet_id = _network(ctx, ec2)
    profile, service_role_arn = _roles(ctx, iam)

    app = ctx.unique_name("sim2real-xsvc-wkapp-")
    eb.create_application(ApplicationName=app, Description="sim2real worker queue check", Tags=_TAG)
    ctx.on_cleanup(lambda: _delete_app(eb, app))

    stack = _python_stack(eb)
    base = _worker_options(vpc_id, subnet_id, profile, service_role_arn)

    # The value one past the documented 1-100 range is refused before anything is launched.
    over_env = ctx.unique_name("sim2real-xsvc-wk-")
    got = _refusal(
        lambda: _create_env(ctx, eb, app, over_env, stack, base + _sqsd(101)),
        lambda: _terminate_and_wait(eb, over_env),
        ctx,
    )
    want = (
        "ConfigurationValidationException",
        "Configuration validation exception: "
        f"Invalid option value: '101' (Namespace: '{_SQSD}', OptionName: 'MaxRetries'): "
        "Value exceeds maximum allowed value: 100",
    )
    assert got == want, f"expected {want!r} for MaxRetries 101, got {got!r}"
    listed = eb.describe_environments(ApplicationName=app, EnvironmentNames=[over_env])["Environments"]
    assert listed == [], f"the refused request still left an environment: {listed!r}"

    # Legal neighbour: the documented maximum launches a worker environment.
    env_name = ctx.unique_name("sim2real-xsvc-wk-")
    _create_env(ctx, eb, app, env_name, stack, base + _sqsd(100))
    ctx.on_cleanup(lambda: _terminate_and_wait(eb, env_name))
    env = _wait_status(ctx, eb, env_name, "Ready", _LAUNCH_WAIT_S)
    assert env["Tier"]["Name"] == "Worker", f"environment tier is {env['Tier']!r}"

    listed_queues = eb.describe_environment_resources(EnvironmentName=env_name)[
        "EnvironmentResources"
    ]["Queues"]
    by_name = {q["Name"]: q["URL"] for q in listed_queues}
    assert sorted(by_name) == ["WorkerDeadLetterQueue", "WorkerQueue"], (
        f"the environment should list a worker queue and a dead-letter queue: {listed_queues!r}"
    )
    worker_url, dlq_url = by_name["WorkerQueue"], by_name["WorkerDeadLetterQueue"]

    attrs = sqs.get_queue_attributes(QueueUrl=worker_url, AttributeNames=["All"])["Attributes"]
    assert "RedrivePolicy" in attrs, f"the worker queue has no RedrivePolicy: {attrs!r}"
    redrive = json.loads(attrs["RedrivePolicy"])
    assert int(redrive["maxReceiveCount"]) == 100, (
        f"maxReceiveCount should equal MaxRetries 100: {redrive!r}"
    )
    dlq_attrs = sqs.get_queue_attributes(QueueUrl=dlq_url, AttributeNames=["All"])["Attributes"]
    assert dlq_attrs["QueueArn"] == redrive["deadLetterTargetArn"], (
        f"the redrive target {redrive!r} is not the environment's dead-letter queue {dlq_attrs!r}"
    )
    assert "RedrivePolicy" not in dlq_attrs, f"the dead-letter queue redrives onward: {dlq_attrs!r}"

    # Terminating the environment removes the queues it created.
    eb.terminate_environment(EnvironmentName=env_name)
    _wait_status(ctx, eb, env_name, "Terminated", _TERMINATE_WAIT_S)
    for url in (worker_url, dlq_url):
        code = _queue_gone(ctx, sqs, url)
        assert code == "AWS.SimpleQueueService.NonExistentQueue", (
            f"a queue of the terminated environment still answers: {code!r}"
        )


def _sqsd(max_retries):
    return [{"Namespace": _SQSD, "OptionName": "MaxRetries", "Value": str(max_retries)}]


def _worker_options(vpc_id, subnet_id, profile, service_role_arn):
    lc = "aws:autoscaling:launchconfiguration"
    return [
        {"Namespace": "aws:ec2:vpc", "OptionName": "VPCId", "Value": vpc_id},
        {"Namespace": "aws:ec2:vpc", "OptionName": "Subnets", "Value": subnet_id},
        {"Namespace": "aws:ec2:vpc", "OptionName": "AssociatePublicIpAddress", "Value": "true"},
        {"Namespace": lc, "OptionName": "IamInstanceProfile", "Value": profile},
        {"Namespace": lc, "OptionName": "InstanceType", "Value": _INSTANCE_TYPE},
        {"Namespace": lc, "OptionName": "DisableIMDSv1", "Value": "true"},
        {"Namespace": "aws:autoscaling:asg", "OptionName": "MinSize", "Value": "1"},
        {"Namespace": "aws:autoscaling:asg", "OptionName": "MaxSize", "Value": "1"},
        {"Namespace": "aws:elasticbeanstalk:environment", "OptionName": "ServiceRole",
         "Value": service_role_arn},
        {"Namespace": "aws:elasticbeanstalk:healthreporting:system", "OptionName": "SystemType",
         "Value": "basic"},
    ]


def _create_env(ctx, eb, app, name, stack, options):
    """CreateEnvironment, retried only while IAM has not yet propagated the new instance profile.

    IAM exposes no propagation signal, so the profile error is retried with backoff.
    """
    for attempt in range(6):
        try:
            return eb.create_environment(
                ApplicationName=app, EnvironmentName=name, SolutionStackName=stack,
                Tier={"Name": "Worker", "Type": "SQS/HTTP"}, OptionSettings=options, Tags=_TAG,
            )
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if attempt == 5 or "instance profile" not in msg.lower():
                raise
            time.sleep(2 ** attempt)
    raise AssertionError("unreachable: the last attempt re-raises")


def _refusal(fn, undo, ctx):
    """(code, message) of the refused call; registers ``undo`` and raises if it was accepted."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    ctx.on_cleanup(undo)
    raise AssertionError(f"MaxRetries 101 was accepted: {result!r}")


def _python_stack(eb):
    stacks = eb.list_available_solution_stacks()["SolutionStacks"]
    usable = [s for s in stacks if "Amazon Linux 2023" in s and "running Python" in s]
    assert usable, f"no Amazon Linux 2023 Python platform among {len(stacks)} stacks"
    return usable[0]


def _bounded(ctx, budget_s):
    left = ctx.time_left()
    return budget_s if left is None else max(0.0, min(budget_s, left - 120))


def _wait_status(ctx, eb, name, status, budget_s):
    deadline = time.monotonic() + _bounded(ctx, budget_s)
    last = None
    delay = 2.0
    while True:
        envs = eb.describe_environments(EnvironmentNames=[name], IncludeDeleted=True)["Environments"]
        last = envs[0] if envs else None
        if last is not None and last["Status"] == status:
            return last
        if time.monotonic() > deadline:
            events = eb.describe_events(EnvironmentName=name, MaxRecords=8)["Events"]
            raise AssertionError(
                f"environment never reached {status}: last={last!r} "
                f"events={[e['Message'] for e in events]!r}"
            )
        time.sleep(delay)
        delay = min(15.0, delay * 1.5)


def _queue_gone(ctx, sqs, url):
    deadline = time.monotonic() + _bounded(ctx, _QUEUE_GONE_WAIT_S)
    while True:
        try:
            sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])
        except ClientError as exc:
            return exc.response["Error"]["Code"]
        if time.monotonic() > deadline:
            return "still-present"
        time.sleep(2)


def _terminate_and_wait(eb, name):
    """Terminate once the environment can take it (a launch must finish first), then wait."""
    deadline = time.monotonic() + _CLEANUP_WAIT_S
    delay = 2.0
    asked = False
    while time.monotonic() < deadline:
        envs = eb.describe_environments(EnvironmentNames=[name], IncludeDeleted=True)["Environments"]
        status = envs[0]["Status"] if envs else "Terminated"
        if status == "Terminated":
            return
        if status == "Ready" and not asked:
            eb.terminate_environment(EnvironmentName=name)
            asked = True
        time.sleep(delay)
        delay = min(15.0, delay * 1.5)
    raise AssertionError(f"environment {name} was not terminated in time")


def _delete_app(eb, app):
    if eb.describe_applications(ApplicationNames=[app])["Applications"]:
        eb.delete_application(ApplicationName=app)


def _network(ctx, ec2):
    """A VPC with one public subnet whose network ACL admits only return traffic."""
    tag = lambda kind: [{"ResourceType": kind, "Tags": _TAG}]  # noqa: E731
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {_INSTANCE_TYPE}: {sorted(offered)!r}"

    vpc_id = ec2.create_vpc(CidrBlock="10.71.0.0/16", TagSpecifications=tag("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc_id], WaiterConfig={"Delay": 1, "MaxAttempts": 60})

    igw = ec2.create_internet_gateway(TagSpecifications=tag("internet-gateway"))
    igw_id = igw["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw_id),
                             "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
    ctx.on_cleanup(_teardown(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id),
        "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))

    acl_id = ec2.create_network_acl(VpcId=vpc_id, TagSpecifications=tag("network-acl"))[
        "NetworkAcl"]["NetworkAclId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_network_acl(NetworkAclId=acl_id),
                             "InvalidNetworkAclID.NotFound"))
    for number, proto in ((100, "6"), (110, "17")):
        ec2.create_network_acl_entry(
            NetworkAclId=acl_id, RuleNumber=number, Protocol=proto, RuleAction="allow",
            Egress=False, CidrBlock="0.0.0.0/0", PortRange={"From": 1024, "To": 65535})
    ec2.create_network_acl_entry(
        NetworkAclId=acl_id, RuleNumber=100, Protocol="-1", RuleAction="allow", Egress=True,
        CidrBlock="0.0.0.0/0")

    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.71.1.0/24", AvailabilityZone=zones[0],
        TagSpecifications=tag("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: _delete_subnet(ec2, subnet_id), "InvalidSubnetID.NotFound"))
    acls = ec2.describe_network_acls(
        Filters=[{"Name": "association.subnet-id", "Values": [subnet_id]}])["NetworkAcls"]
    assoc = [a["NetworkAclAssociationId"] for n in acls for a in n["Associations"]
             if a["SubnetId"] == subnet_id]
    assert len(assoc) == 1, f"subnet should have one network ACL association: {acls!r}"
    ec2.replace_network_acl_association(AssociationId=assoc[0], NetworkAclId=acl_id)

    rt_id = ec2.create_route_table(VpcId=vpc_id, TagSpecifications=tag("route-table"))[
        "RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_route_table(RouteTableId=rt_id),
                             "InvalidRouteTableID.NotFound"))
    ec2.create_route(RouteTableId=rt_id, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw_id)
    rt_assoc = ec2.associate_route_table(RouteTableId=rt_id, SubnetId=subnet_id)["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.disassociate_route_table(AssociationId=rt_assoc),
                             "InvalidAssociationID.NotFound"))
    return vpc_id, subnet_id


def _delete_subnet(ec2, subnet_id):
    """Delete the subnet once interfaces the environment left in it have detached."""
    for attempt in range(10):
        try:
            ec2.delete_subnet(SubnetId=subnet_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(min(30, 2 ** attempt))


def _roles(ctx, iam):
    """An instance profile for the worker and a service role, each with an inline policy."""
    trust = lambda svc: json.dumps({  # noqa: E731
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": svc}, "Action": "sts:AssumeRole"}],
    })
    queues = f"arn:aws:sqs:{ctx.region}:{ctx.account}:awseb-*"
    worker_policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": queues, "Action": [
            "sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:ChangeMessageVisibility",
            "sqs:GetQueueAttributes", "sqs:GetQueueUrl", "sqs:SendMessage"]},
        {"Effect": "Allow", "Resource": "*", "Action": ["cloudwatch:PutMetricData"]},
        # The platform agent reads its bundle and stack metadata to finish the launch.
        {"Effect": "Allow", "Resource": ["arn:aws:s3:::elasticbeanstalk-*",
                                         "arn:aws:s3:::elasticbeanstalk-*/*"],
         "Action": ["s3:GetObject", "s3:ListBucket", "s3:GetBucketLocation"]},
        {"Effect": "Allow", "Resource": "*", "Action": [
            "cloudformation:DescribeStackResource", "cloudformation:DescribeStackResources",
            "cloudformation:SignalResource", "elasticbeanstalk:PutInstanceStatistics"]},
    ]}
    service_policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": "*", "Action": [
            "ec2:DescribeInstances", "ec2:DescribeInstanceStatus", "autoscaling:Describe*",
            "cloudformation:DescribeStacks", "cloudformation:DescribeStackResources",
            "sqs:GetQueueAttributes", "sqs:GetQueueUrl", "elasticloadbalancing:Describe*"]},
    ]}

    def role(prefix, svc, policy):
        name = ctx.unique_name(prefix)
        arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust(svc), Tags=_TAG)[
            "Role"]["Arn"]
        ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
        iam.put_role_policy(RoleName=name, PolicyName="worker-check", PolicyDocument=json.dumps(policy))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="worker-check"), "NoSuchEntity"))
        return name, arn

    worker_role, _ = role("sim2real-xsvc-wkrole-", "ec2.amazonaws.com", worker_policy)
    _, service_arn = role("sim2real-xsvc-wksvc-", "elasticbeanstalk.amazonaws.com", service_policy)

    profile = ctx.unique_name("sim2real-xsvc-wkprof-")
    iam.create_instance_profile(InstanceProfileName=profile, Tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=profile),
                             "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=profile, RoleName=worker_role)
    ctx.on_cleanup(_teardown(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=profile,
                                                      RoleName=worker_role), "NoSuchEntity"))
    roles = iam.get_instance_profile(InstanceProfileName=profile)["InstanceProfile"]["Roles"]
    assert [r["RoleName"] for r in roles] == [worker_role], f"instance profile roles: {roles!r}"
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
