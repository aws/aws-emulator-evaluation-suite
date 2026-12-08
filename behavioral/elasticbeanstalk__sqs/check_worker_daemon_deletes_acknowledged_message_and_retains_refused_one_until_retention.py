"""worker-daemon-deletes-acknowledged-message-and-retains-refused-one-until-retention."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "worker-daemon-deletes-acknowledged-message-and-retains-refused-one-until-retention"
GROUP = "worker-tier"
SERVICES = ["elasticbeanstalk", "sqs"]

SQSD = "aws:elasticbeanstalk:sqsd"
JOB_PATH = "/jobs/run"
JOB_MIME = "text/plain"
RETENTION = 60

#: Answers 200 only to a POST on the configured path, with the configured MIME type, whose body
#: starts with "ack-"; every other POST answers 500, so only the daemon's delete-on-200 removes it.
_WORKER_APP = '''
import os
from http.server import BaseHTTPRequestHandler, HTTPServer


class Worker(BaseHTTPRequestHandler):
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
        body = self.rfile.read(size).decode("utf-8", "replace")
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip()
        good = self.path == JOB_PATH and ctype == JOB_MIME and body.startswith("ack-")
        self._answer(200 if good else 500)


HTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8000"))), Worker).serve_forever()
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


def _bundle() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("Procfile", "web: python3 -u worker.py\n")
        z.writestr("worker.py", f"JOB_PATH = {JOB_PATH!r}\nJOB_MIME = {JOB_MIME!r}\n"
                   + _WORKER_APP)
    return buf.getvalue()


def _env_status(eb, name):
    envs = eb.describe_environments(EnvironmentNames=[name], IncludeDeleted=True)["Environments"]
    live = [e for e in envs if e["Status"] != "Terminated"]
    return live[0]["Status"] if live else "Terminated"


def _terminate(eb, name):
    """Terminate the environment and wait until it is Terminated, so its instance is gone."""
    try:
        eb.terminate_environment(EnvironmentName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidParameterValue":
            raise
    _poll(lambda: _env_status(eb, name), lambda s: s == "Terminated",
          timeout_s=840.0, interval_s=2.0, what=f"environment {name} reaching Terminated")


def _network(ctx, ec2, marker):
    """A VPC with one public subnet in an AZ offering t3.micro, so the instance reaches AWS APIs."""
    tag = [{"Key": "sim2real", "Value": marker}, {"Key": "Name", "Value": marker}]
    vpc = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=[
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
        InternetGatewayId=igw, VpcId=vpc), "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.61.1.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}])
    subnet_id = subnet["Subnet"]["SubnetId"]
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


def _roles(ctx, iam, marker, queue_arn, bucket):
    """An instance profile whose inline policy reads the bundle and consumes only this queue."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role = ctx.unique_name("sim2real-xsvc-wk-role-")
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": marker}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": queue_arn,
         "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:ChangeMessageVisibility",
                    "sqs:GetQueueAttributes", "sqs:GetQueueUrl", "sqs:SendMessage"]},
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="worker", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="worker"),
                             "NoSuchEntity"))
    profile = ctx.unique_name("sim2real-xsvc-wk-prof-")
    iam.create_instance_profile(InstanceProfileName=profile,
                                Tags=[{"Key": "sim2real", "Value": marker}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=profile),
                             "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=profile, RoleName=role)
    ctx.on_cleanup(_teardown(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=profile, RoleName=role), "NoSuchEntity"))
    return profile


def _queue_total(sqs, url):
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=[
        "ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible",
        "ApproximateNumberOfMessagesDelayed"])["Attributes"]
    return sum(int(v) for v in attrs.values())


# timing:real-time — retention: 60 s https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/using-features-managing-env-tiers.html
@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A worker environment reads its sqsd options back, deletes a message its app acknowledges
    with 200 at the configured path and MIME type, and leaves a refused message on a queue with no
    dead-letter queue until the retention period removes it.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/using-features-managing-env-tiers.html
    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/command-options-general.html
    """
    eb = ctx.client("elasticbeanstalk")
    sqs = ctx.client("sqs")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")
    marker = "eb-worker-sqsd"
    ready_deadline_s = _budget_s(ctx, 1000.0)

    queue = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-wk-q-"),
                             Attributes={"MessageRetentionPeriod": str(RETENTION)},
                             tags={"sim2real": marker})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    bucket = ctx.unique_name("sim2real-xsvc-wk-src-")
    bucket_args = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **bucket_args)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="worker.zip", Body=_bundle())
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key="worker.zip"),
                             "NoSuchKey", "NoSuchBucket"))

    profile = _roles(ctx, iam, marker, queue_arn, bucket)
    vpc, subnet = _network(ctx, ec2, marker)

    app = ctx.unique_name("sim2real-xsvc-wk-app-")
    eb.create_application(ApplicationName=app, Tags=[{"Key": "sim2real", "Value": marker}])
    ctx.on_cleanup(_teardown(lambda: eb.delete_application(
        ApplicationName=app, TerminateEnvByForce=True), "InvalidParameterValue"))
    eb.create_application_version(ApplicationName=app, VersionLabel="v1",
                                  SourceBundle={"S3Bucket": bucket, "S3Key": "worker.zip"})
    ctx.on_cleanup(_teardown(lambda: eb.delete_application_version(
        ApplicationName=app, VersionLabel="v1"), "InvalidParameterValue"))

    stacks = eb.list_available_solution_stacks()["SolutionStacks"]
    python = [s for s in stacks if "Amazon Linux 2023" in s and "running Python" in s]
    assert python, f"no Amazon Linux 2023 Python solution stack is offered; got {stacks[:10]!r}"

    sqsd = {"WorkerQueueURL": queue, "HttpPath": JOB_PATH, "MimeType": JOB_MIME,
            "HttpConnections": "2", "ConnectTimeout": "10", "InactivityTimeout": "20",
            "VisibilityTimeout": "30", "ErrorVisibilityTimeout": "2",
            "RetentionPeriod": str(RETENTION)}
    options = [{"Namespace": SQSD, "OptionName": k, "Value": v} for k, v in sqsd.items()] + [
        {"Namespace": "aws:elasticbeanstalk:environment", "OptionName": "EnvironmentType",
         "Value": "SingleInstance"},
        {"Namespace": "aws:autoscaling:launchconfiguration", "OptionName": "InstanceType",
         "Value": "t3.micro"},
        {"Namespace": "aws:autoscaling:launchconfiguration", "OptionName": "IamInstanceProfile",
         "Value": profile},
        {"Namespace": "aws:ec2:vpc", "OptionName": "VPCId", "Value": vpc},
        {"Namespace": "aws:ec2:vpc", "OptionName": "Subnets", "Value": subnet},
        {"Namespace": "aws:ec2:vpc", "OptionName": "AssociatePublicIpAddress", "Value": "true"},
        {"Namespace": "aws:elasticbeanstalk:healthreporting:system", "OptionName": "SystemType",
         "Value": "basic"},
    ]
    env = ctx.unique_name("sim2real-wk-")
    ctx.on_cleanup(lambda: _terminate(eb, env))
    # A new instance profile can be invisible to Elastic Beanstalk for a few seconds.
    for attempt in range(10):
        try:
            eb.create_environment(
                ApplicationName=app, EnvironmentName=env, VersionLabel="v1",
                SolutionStackName=python[0], OptionSettings=options,
                Tier={"Name": "Worker", "Type": "SQS/HTTP"},
                Tags=[{"Key": "sim2real", "Value": marker}])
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
    described = eb.describe_environments(EnvironmentNames=[env])["Environments"][0]
    assert described["Tier"]["Name"] == "Worker", (
        f"the environment must run in the Worker tier; it reports {described['Tier']!r}")

    settings = eb.describe_configuration_settings(ApplicationName=app, EnvironmentName=env)
    read = {o["OptionName"]: o.get("Value")
            for o in settings["ConfigurationSettings"][0]["OptionSettings"]
            if o["Namespace"] == SQSD}
    wrong = {k: (v, read.get(k)) for k, v in sqsd.items() if read.get(k) != v}
    assert not wrong, f"sqsd options must read back as set; (set, read) pairs differ: {wrong!r}"

    acked = "ack-" + ctx.unique_name()
    refused = "refuse-" + ctx.unique_name()
    sqs.send_message(QueueUrl=queue, MessageBody=acked)
    refused_id = sqs.send_message(QueueUrl=queue, MessageBody=refused)["MessageId"]
    acked_seen_after_delete = []

    def peek():
        """Message ids visible now, read with visibility 0 so the daemon's view is unchanged."""
        got = sqs.receive_message(QueueUrl=queue, MaxNumberOfMessages=10, VisibilityTimeout=0,
                                  WaitTimeSeconds=1)
        msgs = got.get("Messages", [])
        acked_seen_after_delete.extend(m["MessageId"] for m in msgs if m["Body"] == acked)
        return {m["MessageId"] for m in msgs}

    # Both phases fall inside the refused message's retention window, which opened at send.
    window_end = time.monotonic() + _budget_s(ctx, RETENTION - 10)
    _poll(lambda: [_queue_total(sqs, queue) for _ in range(3)], lambda c: c == [1, 1, 1],
          timeout_s=max(1.0, window_end - time.monotonic()), interval_s=1.0, max_interval_s=2.0,
          what="the acknowledged message deleted while one message stays on the queue")
    _poll(peek, lambda ids: refused_id in ids,
          timeout_s=max(1.0, window_end - time.monotonic()), interval_s=1.0, max_interval_s=2.0,
          what="the refused message still on the queue within its retention period")

    # Without a dead-letter queue the refused message stays until its retention period ends.
    def remaining():
        visible = peek()
        return [_queue_total(sqs, queue) for _ in range(3)], refused_id in visible

    gone_deadline_s = _budget_s(ctx, 240.0)
    _poll(remaining, lambda r: r == ([0, 0, 0], False),
          timeout_s=gone_deadline_s, interval_s=2.0, max_interval_s=5.0,
          what="the refused message leaving the queue once its retention period ends")
    assert acked_seen_after_delete == [], (
        "the acknowledged message must never reappear once deleted; it was received "
        f"{len(acked_seen_after_delete)} time(s) afterwards")
    attrs = sqs.get_queue_attributes(QueueUrl=queue, AttributeNames=[
        "MessageRetentionPeriod", "RedrivePolicy"])["Attributes"]
    assert attrs.get("MessageRetentionPeriod") == str(RETENTION), (
        f"the queue's retention must remain {RETENTION}s; it reads {attrs!r}")
    assert "RedrivePolicy" not in attrs, (
        f"the queue must have no dead-letter queue configured; it reads {attrs!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
