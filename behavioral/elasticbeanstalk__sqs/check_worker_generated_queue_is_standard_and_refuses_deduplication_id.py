"""worker-generated-queue-is-standard-and-refuses-deduplication-id."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "worker-generated-queue-is-standard-and-refuses-deduplication-id"
GROUP = "worker-tier"
SERVICES = ["elasticbeanstalk", "sqs"]

SQSD = "aws:elasticbeanstalk:sqsd"
DEDUP_ID = "job-7"
DEDUP_MESSAGE = (
    f"Value {DEDUP_ID} for parameter MessageDeduplicationId is invalid. Reason: The request "
    f"include parameter that is not valid for this queue type.")
DRAIN_BUDGET_S = 600.0
NEIGHBOUR_DELAY_S = 120
HOLD_MIN_S = 30.0
DEFAULT_RETENTION = "345600"
QUEUE_RETENTION = "1209600"
LAUNCH_BUDGET_S = 900.0
TERMINATE_BUDGET_S = 900.0

#: A stdlib HTTP app that acknowledges a POST whose body starts with "ack-" and answers 500 to any
#: other, so a body the daemon cannot have deleted stays counted on the queue.
_APP = '''
import os
from http.server import BaseHTTPRequestHandler, HTTPServer


class Ack(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _answer(self, code):
        self.send_response(code)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        self._answer(200)

    def do_POST(self):
        size = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(size).decode("utf-8", "replace") if size else ""
        self._answer(200 if body.startswith("ack-") else 500)


HTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8000"))), Ack).serve_forever()
'''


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


def _teardown_after_detach(undo, *not_found: str):
    """Run ``undo()``, waiting out a bounded DependencyViolation while instance ENIs detach."""

    def run_undo() -> None:
        pause = 2.0
        for attempt in range(9):
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code in not_found:
                    return
                if code != "DependencyViolation" or attempt == 8:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)

    return run_undo


def _error(fn) -> dict:
    """The Error dict ``fn`` raises; an unexpected success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _poll(ctx, read, done, *, budget_s: float, what: str):
    """Read until ``done(value)``, bounded by ``budget_s`` and the check's remaining time."""
    left = ctx.time_left()
    if left is not None:
        budget_s = min(budget_s, max(left - 150.0, 30.0))
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _network(ctx, ec2, label):
    """A VPC with one internet-routed subnet and a security group that admits no inbound traffic."""
    def spec(kind):
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label}]}]

    vpc = ec2.create_vpc(CidrBlock="10.73.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown_after_detach(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})

    gateway = ec2.create_internet_gateway(
        TagSpecifications=spec("internet-gateway"))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=gateway),
                             "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=gateway, VpcId=vpc)
    ctx.on_cleanup(_teardown_after_detach(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=gateway, VpcId=vpc),
        "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": ["t3.micro"]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers t3.micro; offered in {sorted(offered)!r}"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.73.8.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown_after_detach(lambda: ec2.delete_subnet(SubnetId=subnet),
                                          "InvalidSubnetID.NotFound"))

    routes = ec2.create_route_table(
        VpcId=vpc, TagSpecifications=spec("route-table"))["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_route_table(RouteTableId=routes),
                             "InvalidRouteTableID.NotFound"))
    ec2.create_route(RouteTableId=routes, DestinationCidrBlock="0.0.0.0/0", GatewayId=gateway)
    association = ec2.associate_route_table(RouteTableId=routes, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.disassociate_route_table(AssociationId=association),
                             "InvalidAssociationID.NotFound"))

    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-link-sg-"), VpcId=vpc,
        Description="sim2real linked workers, no inbound rules",
        TagSpecifications=spec("security-group"))["GroupId"]
    ctx.on_cleanup(_teardown_after_detach(lambda: ec2.delete_security_group(GroupId=group),
                                          "InvalidGroup.NotFound"))
    return vpc, subnet, group


def _profile(ctx, iam, label):
    """An instance profile whose role carries an inline policy covering the worker daemon."""
    role = ctx.unique_name("sim2real-xsvc-link-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": label}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    allowed = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:ChangeMessageVisibility",
                    "sqs:GetQueueAttributes", "sqs:GetQueueUrl", "sqs:SendMessage"],
         "Resource": f"arn:aws:sqs:{ctx.region}:{ctx.account}:*"},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket", "s3:GetBucketLocation"],
         "Resource": ["arn:aws:s3:::sim2real-xsvc-*", "arn:aws:s3:::elasticbeanstalk-*"]},
        {"Effect": "Allow",
         "Action": ["cloudformation:DescribeStackResource", "cloudformation:DescribeStackResources",
                    "cloudformation:SignalResource"],
         "Resource": f"arn:aws:cloudformation:{ctx.region}:{ctx.account}:stack/awseb-*"},
        {"Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="daemon", PolicyDocument=json.dumps(allowed))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="daemon"),
                             "NoSuchEntity"))
    profile = ctx.unique_name("sim2real-xsvc-link-ip-")
    iam.create_instance_profile(InstanceProfileName=profile, Tags=[{"Key": "sim2real", "Value": label}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=profile),
                             "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=profile, RoleName=role)
    ctx.on_cleanup(_teardown(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=profile, RoleName=role), "NoSuchEntity"))
    return profile


def _zip() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("Procfile", "web: python3 -u app.py\n")
        zf.writestr("app.py", _APP)
    return out.getvalue()


def _version(ctx, eb, s3, bucket, app, label, key):
    """Upload a bundle and register it as a processed application version."""
    s3.put_object(Bucket=bucket, Key=key, Body=_zip())
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchBucket"))
    version = ctx.unique_name("v-")
    eb.create_application_version(ApplicationName=app, VersionLabel=version, Process=True,
                                  SourceBundle={"S3Bucket": bucket, "S3Key": key},
                                  Tags=[{"Key": "sim2real", "Value": label}])
    ctx.on_cleanup(_teardown(lambda: eb.delete_application_version(
        ApplicationName=app, VersionLabel=version, DeleteSourceBundle=False), "InvalidParameterValue"))
    status = _poll(ctx, lambda: eb.describe_application_versions(
        ApplicationName=app, VersionLabels=[version])["ApplicationVersions"][0]["Status"],
        lambda s: s.upper() != "PROCESSING", budget_s=300.0, what="version processing")
    assert status.upper() == "PROCESSED", f"the bundle {key!r} must process, got {status!r}"
    return version


def _env(eb, name):
    found = eb.describe_environments(EnvironmentNames=[name], IncludeDeleted=False)["Environments"]
    return found[0] if found else None


def _terminate_and_wait(ctx, eb, name):
    try:
        eb.terminate_environment(EnvironmentName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidParameterValue":
            raise
    _poll(ctx, lambda: (_env(eb, name) or {}).get("Status"), lambda s: s in (None, "Terminated"),
          budget_s=TERMINATE_BUDGET_S, what=f"environment {name} terminated")


def _launch(ctx, eb, name, **request):
    """CreateEnvironment, retried a bounded number of times while a new profile propagates."""
    pause = 2.0
    for attempt in range(8):
        try:
            eb.create_environment(EnvironmentName=name, **request)
            break
        except ClientError as exc:
            text = str(exc).lower()
            if (exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 7
                    or "profile" not in text):
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    ctx.on_cleanup(lambda: _terminate_and_wait(ctx, eb, name))
    env = _poll(ctx, lambda: _env(eb, name),
                lambda e: e is not None and e["Status"] in ("Ready", "Terminated"),
                budget_s=LAUNCH_BUDGET_S, what=f"environment {name} launched")
    assert env["Status"] == "Ready", f"environment {name} must reach Ready, got {env!r}"
    return env


def _counts(sqs, url):
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=[
        "ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible",
        "ApproximateNumberOfMessagesDelayed"])["Attributes"]
    return tuple(int(attrs[k]) for k in sorted(attrs))


def _settings(eb, app, name):
    """{(namespace, option): value} of the environment's live configuration."""
    sets = eb.describe_configuration_settings(
        ApplicationName=app, EnvironmentName=name)["ConfigurationSettings"]
    assert len(sets) == 1, f"one configuration set expected for {name}, got {len(sets)}"
    return {(o["Namespace"], o["OptionName"]): o.get("Value") for o in sets[0]["OptionSettings"]}


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A worker environment without WorkerQueueURL gets a standard queue: a send carrying
    MessageDeduplicationId is refused and enqueues nothing, while a plain send is consumed by the
    daemon; RetentionPeriod defaults to 345600.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/using-features-managing-env-tiers.html
    """
    eb = ctx.client("elasticbeanstalk")
    sqs = ctx.client("sqs")
    s3 = ctx.client("s3")
    label = "eb-worker-generated-standard-queue"

    vpc, subnet, group = _network(ctx, ctx.client("ec2"), label)
    profile = _profile(ctx, ctx.client("iam"), label)
    app = ctx.unique_name("sim2real-xsvc-stdq-app-")
    eb.create_application(ApplicationName=app, Tags=[{"Key": "sim2real", "Value": label}])
    ctx.on_cleanup(_teardown(lambda: eb.delete_application(
        ApplicationName=app, TerminateEnvByForce=True), "InvalidParameterValue"))

    bucket = ctx.unique_name("sim2real-xsvc-stdq-")
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    version = _version(ctx, eb, s3, bucket, app, label, "worker/bundle.zip")

    stacks = eb.list_available_solution_stacks()["SolutionStacks"]
    python = [s for s in stacks if "Amazon Linux 2023" in s and "running Python 3" in s]
    assert python, f"an Amazon Linux 2023 Python stack must be offered; first stacks {stacks[:6]!r}"

    def opt(ns, name, value):
        return {"Namespace": ns, "OptionName": name, "Value": value}

    name = ctx.unique_name("sim2real-sq-")[:40]
    _launch(
        ctx, eb, name, ApplicationName=app, VersionLabel=version, SolutionStackName=python[0],
        Tier={"Name": "Worker", "Type": "SQS/HTTP"}, Tags=[{"Key": "sim2real", "Value": label}],
        OptionSettings=[
            opt("aws:elasticbeanstalk:environment", "EnvironmentType", "SingleInstance"),
            opt("aws:elasticbeanstalk:healthreporting:system", "SystemType", "basic"),
            opt("aws:ec2:instances", "InstanceTypes", "t3.micro"),
            opt("aws:autoscaling:launchconfiguration", "IamInstanceProfile", profile),
            opt("aws:autoscaling:launchconfiguration", "DisableIMDSv1", "true"),
            opt("aws:autoscaling:launchconfiguration", "SecurityGroups", group),
            opt("aws:autoscaling:launchconfiguration", "DisableDefaultEC2SecurityGroup", "true"),
            opt("aws:ec2:vpc", "VPCId", vpc),
            opt("aws:ec2:vpc", "Subnets", subnet),
            opt("aws:ec2:vpc", "AssociatePublicIpAddress", "true"),
        ])

    queues = eb.describe_environment_resources(EnvironmentName=name)["EnvironmentResources"]["Queues"]
    url = {q.get("Name"): q.get("URL") for q in queues}.get("WorkerQueue")
    assert url, f"the environment must report a WorkerQueue; reported roles {[q.get('Name') for q in queues]!r}"
    settings = _settings(eb, app, name)
    assert settings.get((SQSD, "RetentionPeriod")) == DEFAULT_RETENTION, (
        f"RetentionPeriod must default to {DEFAULT_RETENTION}; it reads "
        f"{settings.get((SQSD, 'RetentionPeriod'))!r}")

    # SQS describes the generated queue as standard; it keeps messages for the SQS maximum, and
    # the daemon, not the queue, discards a message older than RetentionPeriod.
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["All"])["Attributes"]
    assert "FifoQueue" not in attrs and not url.endswith(".fifo"), (
        f"the generated queue must be standard; FifoQueue={attrs.get('FifoQueue')!r}, "
        f".fifo suffix={url.endswith('.fifo')!r}")
    assert attrs.get("MessageRetentionPeriod") == QUEUE_RETENTION, (
        f"the generated queue must retain messages {QUEUE_RETENTION}s; it reads "
        f"{attrs.get('MessageRetentionPeriod')!r}")

    # A FIFO-only deduplication id is refused; the app would answer 500 to this body, so had it
    # been enqueued it would stay counted on the queue.
    err = _error(lambda: sqs.send_message(QueueUrl=url, MessageBody=f"keep-{ctx.unique_name('m')}",
                                          MessageDeduplicationId=DEDUP_ID))
    assert err.get("Code") == "InvalidParameterValue", f"refusal code {err.get('Code')!r}: {err!r}"
    assert err.get("Message") == DEDUP_MESSAGE, f"refusal message {err.get('Message')!r}"

    # The legal neighbour, the same send without the id, is accepted; its delay keeps it on the
    # queue long enough to be counted before the daemon can receive it.
    sent_at = time.monotonic()
    sent = sqs.send_message(QueueUrl=url, MessageBody=f"ack-{ctx.unique_name('m')}",
                            DelaySeconds=NEIGHBOUR_DELAY_S)
    assert sent.get("MessageId"), f"a plain send must return a MessageId: {sent!r}"
    _poll(ctx, lambda: _counts(sqs, url), lambda c: c != (0, 0, 0), budget_s=NEIGHBOUR_DELAY_S,
          what="the worker queue counting the delayed plain send")

    # Once the delay ends the daemon receives the plain send and deletes it on the app's 200. A
    # refused body that had been enqueued would stay on the queue, the app answering 500 to it, so
    # the queue must read empty on consecutive reads for three times the drain latency; the
    # approximate counts lag, so a nonzero read restarts the run.
    ready_at = sent_at + NEIGHBOUR_DELAY_S
    run = {"since": None, "reads": 0}

    def settled(read) -> bool:
        counts, now = read
        if counts != (0, 0, 0) or now < ready_at:
            run.update(since=None, reads=0)
            return False
        if run["since"] is None:
            run["since"] = now
        run["reads"] += 1
        held = now - run["since"]
        return run["reads"] >= 3 and held >= max(3.0 * (run["since"] - ready_at), HOLD_MIN_S)

    _poll(ctx, lambda: (_counts(sqs, url), time.monotonic()), settled,
          budget_s=NEIGHBOUR_DELAY_S + DRAIN_BUDGET_S,
          what="the worker queue empty on consecutive reads after the daemon deletes the plain send")
    left = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
    assert not left.get("Messages"), (
        f"no message may remain on the worker queue; received "
        f"{[m.get('Body') for m in left['Messages']]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
