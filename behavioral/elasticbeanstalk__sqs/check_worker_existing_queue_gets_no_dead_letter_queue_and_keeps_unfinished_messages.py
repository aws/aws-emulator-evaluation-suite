"""worker-existing-queue-gets-no-dead-letter-queue-and-keeps-unfinished-messages."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "worker-existing-queue-gets-no-dead-letter-queue-and-keeps-unfinished-messages"
GROUP = "worker-tier"
SERVICES = ["elasticbeanstalk", "sqs"]

#: Elastic Beanstalk MaxRetries; it bounds deliveries only where a dead-letter queue exists.
_MAX_RETRIES = 2
#: Receives a refused message must survive to show nothing dead-lettered it at MaxRetries.
_SURVIVED_RECEIVES = _MAX_RETRIES + 4
#: Bounds on the slow phases: provisioning, a worker draining its queue, termination.
_READY_BUDGET_S = 1200.0
_DRAIN_BUDGET_S = 600.0
_TERMINATE_BUDGET_S = 900.0

#: The worker application: 200 for the accepted body, 500 for any other.
_WORKER_SOURCE = '''
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Worker(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _reply(self, status):
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        self._reply(200)

    def do_POST(self):
        size = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(size).decode("utf-8", "replace")
        self._reply(200 if body == ACCEPTED_BODY else 500)


ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8000"))), Worker).serve_forever()
'''


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo`` and treats only the resource's own not-found codes as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _teardown_held(undo, *not_found: str):
    """Like ``_teardown``, but waits out a DependencyViolation while released ENIs detach."""

    def run_undo() -> None:
        delay = 2.0
        for attempt in range(8):
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code in not_found:
                    return
                if code != "DependencyViolation" or attempt == 7:
                    raise
            time.sleep(delay)
            delay = min(delay * 2, 30.0)

    return run_undo


def _wait_for(ctx, read, done, *, budget_s: float, pause_s: float, what: str):
    """Read until ``done(value)``; raise quoting the last value once the budget is spent."""
    left = ctx.time_left()
    if left is not None:
        budget_s = min(budget_s, max(left - 120.0, 30.0))
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: not reached within {budget_s:.0f}s, last read {value!r}")
        time.sleep(pause_s)


def _bundle(accepted_body: str) -> bytes:
    """A stdlib-only Python source bundle that accepts one body and refuses the rest."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("Procfile", "web: python3 -u worker.py\n")
        zf.writestr("worker.py", f"ACCEPTED_BODY = {accepted_body!r}\n{_WORKER_SOURCE}")
    return out.getvalue()


def _own_network(ctx, ec2, label):
    """A VPC with one public subnet (internet gateway egress) and an ingress-free security group."""
    tag_spec = lambda kind: [{"ResourceType": kind, "Tags": [  # noqa: E731
        {"Key": "sim2real", "Value": label}, {"Key": "Name", "Value": ctx.unique_name("sim2real-xsvc-")}]}]
    vpc = ec2.create_vpc(CidrBlock="10.62.0.0/16", TagSpecifications=tag_spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown_held(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})

    igw = ec2.create_internet_gateway(
        TagSpecifications=tag_spec("internet-gateway"))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw),
                             "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(_teardown_held(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc),
        "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": ["t3.micro"]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone in {ctx.region} offers t3.micro; offerings {sorted(offered)!r}"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.62.4.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=tag_spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown_held(lambda: ec2.delete_subnet(SubnetId=subnet),
                                  "InvalidSubnetID.NotFound"))

    table = ec2.create_route_table(
        VpcId=vpc, TagSpecifications=tag_spec("route-table"))["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_route_table(RouteTableId=table),
                             "InvalidRouteTableID.NotFound"))
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    assoc = ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.disassociate_route_table(AssociationId=assoc),
                             "InvalidAssociationID.NotFound"))

    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-worker-sg-"), VpcId=vpc,
        Description="sim2real worker instances, egress only",
        TagSpecifications=tag_spec("security-group"))["GroupId"]
    ctx.on_cleanup(_teardown_held(lambda: ec2.delete_security_group(GroupId=group),
                                  "InvalidGroup.NotFound"))
    return vpc, subnet, group


def _instance_profile(ctx, iam, label, queue_arn):
    """An EC2 role with an inline policy for the worker daemon, wrapped in an instance profile."""
    role = ctx.unique_name("sim2real-xsvc-worker-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": label}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:ChangeMessageVisibility",
                    "sqs:GetQueueAttributes", "sqs:GetQueueUrl", "sqs:SendMessage"],
         "Resource": queue_arn},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket", "s3:GetBucketLocation"],
         "Resource": ["arn:aws:s3:::sim2real-xsvc-*", "arn:aws:s3:::elasticbeanstalk-*"]},
        {"Effect": "Allow",
         "Action": ["cloudformation:DescribeStackResource", "cloudformation:DescribeStackResources",
                    "cloudformation:SignalResource"],
         "Resource": f"arn:aws:cloudformation:{ctx.region}:{ctx.account}:stack/awseb-*"},
        {"Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="worker-daemon", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="worker-daemon"),
                             "NoSuchEntity"))
    profile = ctx.unique_name("sim2real-xsvc-worker-profile-")
    iam.create_instance_profile(InstanceProfileName=profile,
                                Tags=[{"Key": "sim2real", "Value": label}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=profile),
                             "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=profile, RoleName=role)
    ctx.on_cleanup(_teardown(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=profile, RoleName=role), "NoSuchEntity"))
    return profile


def _source_version(ctx, s3, eb, app, label, accepted_body):
    """Upload the bundle to the check's own bucket and register it as a processed version."""
    bucket = ctx.unique_name("sim2real-xsvc-bundle-")
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": label}]})
    key = "worker/bundle.zip"
    s3.put_object(Bucket=bucket, Key=key, Body=_bundle(accepted_body))
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchBucket"))
    version = ctx.unique_name("v-")
    eb.create_application_version(
        ApplicationName=app, VersionLabel=version, Process=True,
        SourceBundle={"S3Bucket": bucket, "S3Key": key},
        Tags=[{"Key": "sim2real", "Value": label}])
    ctx.on_cleanup(_teardown(lambda: eb.delete_application_version(
        ApplicationName=app, VersionLabel=version, DeleteSourceBundle=False),
        "InvalidParameterValue"))
    status = _wait_for(
        ctx, lambda: eb.describe_application_versions(
            ApplicationName=app, VersionLabels=[version])["ApplicationVersions"][0]["Status"],
        lambda s: s.upper() != "PROCESSING", budget_s=300.0, pause_s=2.0,
        what="application version processing")
    assert status.upper() == "PROCESSED", f"the bundle must process cleanly, got Status={status!r}"
    return version


def _python_stack(eb) -> str:
    """The Amazon Linux 2023 Python solution stack the service offers."""
    stacks = eb.list_available_solution_stacks()["SolutionStacks"]
    python = [s for s in stacks if "Amazon Linux 2023" in s and "running Python 3" in s]
    assert python, f"no Amazon Linux 2023 Python solution stack is offered; first stacks {stacks[:8]!r}"
    return python[0]


def _env_status(eb, name):
    found = eb.describe_environments(EnvironmentNames=[name], IncludeDeleted=False)["Environments"]
    return found[0] if found else None


def _terminate(ctx, eb, name):
    """Terminate the environment and wait until it is no longer listed or reads Terminated."""
    try:
        eb.terminate_environment(EnvironmentName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidParameterValue":
            raise
    _wait_for(ctx, lambda: (_env_status(eb, name) or {}).get("Status"),
              lambda s: s in (None, "Terminated"), budget_s=_TERMINATE_BUDGET_S, pause_s=2.0,
              what=f"environment {name} terminating")


def _launch_worker(ctx, eb, **request):
    """CreateEnvironment, retried a bounded number of times while the new profile propagates."""
    delay = 2.0
    for attempt in range(10):
        try:
            eb.create_environment(**request)
            break
        except ClientError as exc:
            text = str(exc).lower()
            if (exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 9
                    or not ("profile" in text or "role" in text)):
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    name = request["EnvironmentName"]
    ctx.on_cleanup(lambda: _terminate(ctx, eb, name))
    env = _wait_for(ctx, lambda: _env_status(eb, name),
                    lambda e: e is not None and e["Status"] in ("Ready", "Terminated"),
                    budget_s=_READY_BUDGET_S, pause_s=2.0, what=f"environment {name} launching")
    assert env["Status"] == "Ready", f"the worker environment must launch to Ready, got {env!r}"
    return env


def _queue_counts(sqs, url):
    """(visible, delayed, in flight) message counts of a queue."""
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=[
        "ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible",
        "ApproximateNumberOfMessagesDelayed"])["Attributes"]
    return tuple(int(attrs[k]) for k in sorted(attrs))


def _peek(sqs, url):
    """Receive without hiding: (body, ApproximateReceiveCount) of each visible message."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
                              VisibilityTimeout=0, AttributeNames=["ApproximateReceiveCount"])
    return [(m["Body"], int(m["Attributes"]["ApproximateReceiveCount"]))
            for m in got.get("Messages", [])]


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """On a caller's queue the worker adds no dead-letter queue: a refused message stays past
    MaxRetries until the caller sets a redrive policy."""
    eb = ctx.client("elasticbeanstalk")
    sqs = ctx.client("sqs")
    label = "eb-worker-existing-queue"
    token = ctx.unique_name("t")
    accepted = f"accept {token}"
    refused = f"refuse {token}"

    queue_tags = {"sim2real": label}
    work_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-work-"),
                                tags=queue_tags)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=work_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    side_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-side-"),
                                tags=queue_tags)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=side_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    work_arn = sqs.get_queue_attributes(
        QueueUrl=work_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    side_arn = sqs.get_queue_attributes(
        QueueUrl=side_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    vpc, subnet, group = _own_network(ctx, ctx.client("ec2"), label)
    profile = _instance_profile(ctx, ctx.client("iam"), label, work_arn)
    app = ctx.unique_name("sim2real-xsvc-worker-app-")
    eb.create_application(ApplicationName=app, Tags=[{"Key": "sim2real", "Value": label}])
    ctx.on_cleanup(_teardown(lambda: eb.delete_application(
        ApplicationName=app, TerminateEnvByForce=True), "InvalidParameterValue"))
    version = _source_version(ctx, ctx.client("s3"), eb, app, label, accepted)

    def opt(ns, name, value):
        return {"Namespace": ns, "OptionName": name, "Value": value}

    env_name = ctx.unique_name("sim2real-wk-")
    _launch_worker(
        ctx, eb, ApplicationName=app, EnvironmentName=env_name, VersionLabel=version,
        SolutionStackName=_python_stack(eb), Tier={"Name": "Worker", "Type": "SQS/HTTP"},
        Tags=[{"Key": "sim2real", "Value": label}],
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
            opt("aws:elasticbeanstalk:sqsd", "WorkerQueueURL", work_url),
            opt("aws:elasticbeanstalk:sqsd", "MaxRetries", str(_MAX_RETRIES)),
            opt("aws:elasticbeanstalk:sqsd", "ErrorVisibilityTimeout", "2"),
        ])

    # Elastic Beanstalk reads the caller's queue and wires no dead-letter queue to it.
    queues = eb.describe_environment_resources(
        EnvironmentName=env_name)["EnvironmentResources"]["Queues"]
    by_role = {q.get("Name"): q.get("URL") for q in queues}
    assert by_role.get("WorkerQueue") == work_url, (
        f"the environment's worker queue must be the caller's queue; roles with a URL {[(r, bool(u)) for r, u in by_role.items()]!r}")
    assert all(url == "" for role, url in by_role.items() if role != "WorkerQueue"), (
        f"no dead-letter queue may be provisioned beside a caller's queue; roles with a URL {[(r, bool(u)) for r, u in by_role.items()]!r}")
    attrs = sqs.get_queue_attributes(QueueUrl=work_url, AttributeNames=["All"])["Attributes"]
    assert "RedrivePolicy" not in attrs, (
        f"a caller's worker queue must get no redrive policy; it carries {attrs.get('RedrivePolicy')!r}")

    # Positive control: the acknowledged body is consumed and deleted.
    sqs.send_message(QueueUrl=work_url, MessageBody=accepted)
    _wait_for(ctx, lambda: _queue_counts(sqs, work_url), lambda c: c == (0, 0, 0),
              budget_s=_DRAIN_BUDGET_S, pause_s=2.0, what="the acknowledged body being deleted")

    # The refused body outlives MaxRetries deliveries: nothing dead-letters it. Its receive count
    # less the receives of this check's own peeks is what the daemon received.
    sqs.send_message(QueueUrl=work_url, MessageBody=refused)
    own_receives = 0

    def _daemon_receives():
        nonlocal own_receives
        counts = [n for body, n in _peek(sqs, work_url) if body == refused]
        if not counts:
            return None
        own_receives += 1
        return counts[0] - own_receives

    _wait_for(ctx, _daemon_receives, lambda n: n is not None and n >= _SURVIVED_RECEIVES,
              budget_s=_DRAIN_BUDGET_S, pause_s=5.0,
              what=f"the refused body still queued after {_SURVIVED_RECEIVES} daemon receives, "
                   f"beyond MaxRetries={_MAX_RETRIES}")

    # The caller's own redrive policy is what dead-letters it.
    sqs.set_queue_attributes(QueueUrl=work_url, Attributes={"RedrivePolicy": json.dumps(
        {"deadLetterTargetArn": side_arn, "maxReceiveCount": 1})})
    moved: list[str] = []

    def _drain_side():
        got = sqs.receive_message(QueueUrl=side_url, MaxNumberOfMessages=10, WaitTimeSeconds=10,
                                  VisibilityTimeout=600).get("Messages", [])
        moved.extend(m["Body"] for m in got)
        return list(moved)

    _wait_for(ctx, _drain_side, lambda bodies: refused in bodies, budget_s=_DRAIN_BUDGET_S,
              pause_s=1.0, what="the refused body reaching the caller's dead-letter queue")
    assert moved == [refused], f"only the refused body may be dead-lettered; got {moved!r}"
    _wait_for(ctx, lambda: _queue_counts(sqs, work_url), lambda c: c == (0, 0, 0),
              budget_s=_DRAIN_BUDGET_S, pause_s=2.0, what="the worker queue emptying")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
