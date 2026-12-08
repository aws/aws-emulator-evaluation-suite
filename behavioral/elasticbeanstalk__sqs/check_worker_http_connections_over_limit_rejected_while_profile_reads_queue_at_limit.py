"""worker-http-connections-over-limit-rejected-while-profile-reads-queue-at-limit."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "worker-http-connections-over-limit-rejected-while-profile-reads-queue-at-limit"
GROUP = "worker-tier"
SERVICES = ["elasticbeanstalk", "sqs"]

# The worker app relays what the daemon POSTed (body and sqsd headers) to a result queue,
# using the instance profile's credentials through the platform's AWS CLI.
_APP = r'''
import json
import os
import subprocess


def application(environ, start_response):
    if environ.get("REQUEST_METHOD") == "POST":
        size = int(environ.get("CONTENT_LENGTH") or 0)
        seen = {
            "body": environ["wsgi.input"].read(size).decode("utf-8"),
            "path": environ.get("PATH_INFO"),
            "msgid": environ.get("HTTP_X_AWS_SQSD_MSGID"),
            "queue": environ.get("HTTP_X_AWS_SQSD_QUEUE"),
            "color": environ.get("HTTP_X_AWS_SQSD_ATTR_COLOR"),
            "blob": environ.get("HTTP_X_AWS_SQSD_ATTR_BLOB"),
            "agent": environ.get("HTTP_USER_AGENT"),
        }
        done = subprocess.run(
            ["aws", "sqs", "send-message", "--region", os.environ["RELAY_REGION"],
             "--queue-url", os.environ["RELAY_QUEUE_URL"], "--message-body", json.dumps(seen)],
            capture_output=True, timeout=60)
        if done.returncode != 0:
            start_response("500 Internal Server Error", [("Content-Type", "text/plain")])
            return [done.stderr[-500:]]
    start_response("200 OK", [("Content-Type", "text/plain")])
    return [b"ok"]
'''


def _teardown(undo, *gone_codes: str):
    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return _run


def _bounded(ctx, timeout_s):
    """timeout_s, cut to the time the runner has left less 10 s, so the wait fails first."""
    left = ctx.time_left()
    return timeout_s if left is None else max(1.0, min(timeout_s, left - 10.0))


def _backoff_poll(ctx, read, done, *, budget_s: float, what: str):
    """Read first, then back off from 2 s to 20 s between reads; raises at the budget."""
    budget_s = _bounded(ctx, budget_s)
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget_s:.0f}s")
        time.sleep(min(delay, max(0.0, deadline - time.monotonic())))
        delay = min(delay * 1.5, 20.0)


def _network(ctx, ec2) -> tuple[str, str, str]:
    """An own VPC with one public subnet and a security group that admits nothing inbound."""
    tag = [{"Key": "sim2real", "Value": CHECK}]
    vpc = ec2.create_vpc(CidrBlock="10.62.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tag + [{"Key": "Name", "Value": ctx.unique_name("sim2real-xsvc-ebv-")}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": ["t3.micro"]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers t3.micro; offerings {sorted(offered)!r}"

    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.62.1.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))

    igw = ec2.create_internet_gateway(TagSpecifications=[
        {"ResourceType": "internet-gateway", "Tags": tag}])["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw),
                             "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(_teardown(lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc),
                             "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))

    rtb = ec2.create_route_table(VpcId=vpc, TagSpecifications=[
        {"ResourceType": "route-table", "Tags": tag}])["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_route_table(RouteTableId=rtb),
                             "InvalidRouteTableID.NotFound"))
    ec2.create_route(RouteTableId=rtb, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    assoc = ec2.associate_route_table(RouteTableId=rtb, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.disassociate_route_table(AssociationId=assoc),
                             "InvalidAssociationID.NotFound"))

    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-ebsg-"), Description="sim2real worker, no ingress",
        VpcId=vpc, TagSpecifications=[{"ResourceType": "security-group", "Tags": tag}])["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg), "InvalidGroup.NotFound"))
    return vpc, subnet, sg


def _role(ctx, iam, principal: str, policy: dict) -> str:
    name = ctx.unique_name("sim2real-xsvc-ebr-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="inline"),
                             "NoSuchEntity"))
    return name


def _queue(ctx, sqs, prefix: str) -> tuple[str, str, str]:
    name = ctx.unique_name(prefix)
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return name, url, arn


def _env_status(eb, name: str):
    envs = eb.describe_environments(EnvironmentNames=[name], IncludeDeleted=False)["Environments"]
    return envs[0]["Status"] if envs else None


def _terminate(ctx, eb, name: str) -> None:
    try:
        eb.terminate_environment(EnvironmentName=name, ForceTerminate=True)
    except ClientError as exc:
        err = exc.response["Error"]
        # An environment already terminating, or never created, answers InvalidParameterValue.
        if err["Code"] != "InvalidParameterValue":
            raise
    _backoff_poll(ctx, lambda: _env_status(eb, name), lambda s: s in (None, "Terminated"),
                  budget_s=900.0, what=f"environment {name} terminating")


def _options(profile: str, service_role: str, vpc: str, subnet: str, sg: str, work_url: str,
             relay_url: str, region: str, connections: str) -> list[dict]:
    def opt(ns, name, value):
        return {"Namespace": ns, "OptionName": name, "Value": value}

    return [
        opt("aws:elasticbeanstalk:environment", "EnvironmentType", "SingleInstance"),
        opt("aws:elasticbeanstalk:environment", "ServiceRole", service_role),
        opt("aws:elasticbeanstalk:healthreporting:system", "SystemType", "basic"),
        opt("aws:autoscaling:launchconfiguration", "InstanceType", "t3.micro"),
        opt("aws:autoscaling:launchconfiguration", "IamInstanceProfile", profile),
        opt("aws:autoscaling:launchconfiguration", "SecurityGroups", sg),
        opt("aws:ec2:vpc", "VPCId", vpc),
        opt("aws:ec2:vpc", "Subnets", subnet),
        opt("aws:ec2:vpc", "AssociatePublicIpAddress", "true"),
        opt("aws:elasticbeanstalk:sqsd", "WorkerQueueURL", work_url),
        opt("aws:elasticbeanstalk:sqsd", "HttpPath", "/work"),
        opt("aws:elasticbeanstalk:sqsd", "HttpConnections", connections),
        opt("aws:elasticbeanstalk:application:environment", "RELAY_QUEUE_URL", relay_url),
        opt("aws:elasticbeanstalk:application:environment", "RELAY_REGION", region),
    ]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "concern:eventing", "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A worker environment whose instance profile alone grants queue access consumes the queue and
    POSTs each message with its id, queue name and string attributes; HttpConnections 101 is refused.
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    sqs = ctx.client("sqs")
    eb = ctx.client("elasticbeanstalk")

    vpc, subnet, sg = _network(ctx, ec2)
    work_name, work_url, work_arn = _queue(ctx, sqs, "sim2real-xsvc-ebwork-")
    _, relay_url, relay_arn = _queue(ctx, sqs, "sim2real-xsvc-ebrelay-")

    bucket = ctx.unique_name("sim2real-xsvc-ebsrc-")
    # S3 takes a LocationConstraint only outside us-east-1, where it refuses one.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("application.py", _APP)
    s3.put_object(Bucket=bucket, Key="worker.zip", Body=buf.getvalue())
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key="worker.zip"), "NoSuchKey"))

    instance_role = _role(ctx, iam, "ec2.amazonaws.com", {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": work_arn, "Action": [
            "sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:ChangeMessageVisibility",
            "sqs:GetQueueAttributes", "sqs:GetQueueUrl"]},
        {"Effect": "Allow", "Resource": relay_arn, "Action": "sqs:SendMessage"},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"], "Resource": [
            f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*",
            "arn:aws:s3:::elasticbeanstalk-*", "arn:aws:s3:::elasticbeanstalk-*/*"]},
        {"Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*"},
    ]})
    profile = ctx.unique_name("sim2real-xsvc-ebp-")
    iam.create_instance_profile(InstanceProfileName=profile, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=profile),
                             "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=profile, RoleName=instance_role)
    ctx.on_cleanup(_teardown(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=profile, RoleName=instance_role), "NoSuchEntity"))

    service_role = _role(ctx, iam, "elasticbeanstalk.amazonaws.com", {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": "*", "Action": [
            "ec2:DescribeInstances", "ec2:DescribeInstanceStatus", "ec2:DescribeSecurityGroups",
            "ec2:DescribeAddresses", "autoscaling:DescribeAutoScalingGroups",
            "autoscaling:DescribeAutoScalingInstances", "autoscaling:DescribeScalingActivities",
            "autoscaling:DescribeNotificationConfigurations", "autoscaling:PutNotificationConfiguration",
            "cloudformation:DescribeStacks", "cloudformation:DescribeStackResource",
            "cloudformation:DescribeStackResources", "elasticloadbalancing:DescribeLoadBalancers",
            "elasticloadbalancing:DescribeTargetHealth", "sns:Publish"]},
        {"Effect": "Allow", "Resource": work_arn, "Action": ["sqs:GetQueueAttributes", "sqs:GetQueueUrl"]},
    ]})

    app = ctx.unique_name("sim2real-xsvc-eba-")
    eb.create_application(ApplicationName=app, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: eb.delete_application(
        ApplicationName=app, TerminateEnvByForce=True), "InvalidParameterValue"))
    eb.create_application_version(ApplicationName=app, VersionLabel="v1", Process=True,
                                  SourceBundle={"S3Bucket": bucket, "S3Key": "worker.zip"})
    _backoff_poll(
        ctx,
        lambda: eb.describe_application_versions(ApplicationName=app, VersionLabels=["v1"])
        ["ApplicationVersions"][0]["Status"],
        lambda s: s in ("PROCESSED", "FAILED"), budget_s=180.0, what="application version v1")

    stacks = [s for s in eb.list_available_solution_stacks()["SolutionStacks"]
              if "Amazon Linux 2023" in s and "running Python" in s]
    assert stacks, "no Amazon Linux 2023 Python solution stack is offered"
    tier = {"Name": "Worker", "Type": "SQS/HTTP"}

    twin = ctx.unique_name("sim2real-xsvc-ebw-")[:40]
    twin_opts = _options(profile, service_role, vpc, subnet, sg, work_url, relay_url, ctx.region, "100")
    delay = 2.0
    for attempt in range(10):
        try:
            eb.create_environment(ApplicationName=app, EnvironmentName=twin, VersionLabel="v1",
                                  SolutionStackName=stacks[0], Tier=tier, OptionSettings=twin_opts,
                                  Tags=[{"Key": "sim2real", "Value": CHECK}])
            break
        except ClientError as exc:
            # A just-made instance profile can be unknown to the service for a few seconds.
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 9 \
                    or "profile" not in exc.response["Error"]["Message"].lower():
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)
    ctx.on_cleanup(lambda: _terminate(ctx, eb, twin))

    status = _backoff_poll(ctx, lambda: _env_status(eb, twin), lambda s: s in ("Ready", "Terminated", None),
                           budget_s=1200.0, what=f"environment {twin} launching")
    assert status == "Ready", f"the worker environment ended {status!r}, expected 'Ready'"

    body = json.dumps({"job": ctx.unique_name("job-")})
    sent = sqs.send_message(QueueUrl=work_url, MessageBody=body, MessageAttributes={
        "color": {"DataType": "String", "StringValue": "teal"},
        "blob": {"DataType": "Binary", "BinaryValue": b"\x00\x01"},
    })

    def _relayed():
        got = sqs.receive_message(QueueUrl=relay_url, MaxNumberOfMessages=1,
                                  WaitTimeSeconds=20).get("Messages", [])
        return json.loads(got[0]["Body"]) if got else None

    seen = _backoff_poll(ctx, _relayed, lambda v: v is not None, budget_s=600.0,
                         what="the worker relaying the consumed message")
    assert seen["body"] == body, f"the worker was POSTed {seen['body']!r}, expected {body!r}"
    assert seen["path"] == "/work", f"the daemon POSTed to {seen['path']!r}, expected the HttpPath '/work'"
    assert seen["msgid"] == sent["MessageId"], (
        f"X-Aws-Sqsd-Msgid was {seen['msgid']!r}, expected the MessageId SendMessage returned")
    assert seen["queue"] == work_name, f"X-Aws-Sqsd-Queue was {seen['queue']!r}, expected {work_name!r}"
    assert seen["color"] == "teal", f"the string attribute header was {seen['color']!r}, expected 'teal'"
    assert seen["blob"] is None, f"the binary attribute reached the app as {seen['blob']!r}; it is discarded"
    assert (seen["agent"] or "").startswith("aws-sqsd"), f"User-Agent was {seen['agent']!r}"

    counts = _backoff_poll(
        ctx,
        lambda: sqs.get_queue_attributes(QueueUrl=work_url, AttributeNames=[
            "ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"])["Attributes"],
        lambda a: a["ApproximateNumberOfMessages"] == "0" and a["ApproximateNumberOfMessagesNotVisible"] == "0",
        budget_s=120.0, what="the acknowledged message leaving the worker queue")
    assert counts["ApproximateNumberOfMessages"] == "0", f"worker queue still holds {counts!r}"

    refused = ctx.unique_name("sim2real-xsvc-ebx-")[:40]
    over = _options(profile, service_role, vpc, subnet, sg, work_url, relay_url, ctx.region, "101")
    try:
        accepted = eb.create_environment(ApplicationName=app, EnvironmentName=refused, VersionLabel="v1",
                                         SolutionStackName=stacks[0], Tier=tier, OptionSettings=over,
                                         Tags=[{"Key": "sim2real", "Value": CHECK}])
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(lambda: _terminate(ctx, eb, refused))
        raise AssertionError(f"HttpConnections 101 was accepted: {accepted.get('Status')!r}")
    want = ("ConfigurationValidationException",
            "Configuration validation exception: Invalid option value: '101' (Namespace: "
            "'aws:elasticbeanstalk:sqsd', OptionName: 'HttpConnections'): Value exceeds "
            "maximum allowed value: 100")
    assert got == want, f"HttpConnections 101 answered {got!r}, expected {want!r}"
    assert _env_status(eb, refused) is None, "the refused environment exists after the refusal"

    _terminate(ctx, eb, twin)
    assert _env_status(eb, twin) in (None, "Terminated"), "the worker environment is still live"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
