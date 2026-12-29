"""command-output-upload-uses-the-node-profile-not-the-caller."""
from __future__ import annotations

import json
import re
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "command-output-upload-uses-the-node-profile-not-the-caller"
GROUP = "run-command-output"
SERVICES = ["s3", "ssm"]

_IMAGE_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_CORE_POLICY = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_NODE_TYPE = "t3.micro"
_ONLINE_WAIT_S = 600.0
_COMMAND_WAIT_S = 240.0
_DONE = {"Success", "Failed", "Cancelled", "TimedOut", "DeliveryTimedOut", "ExecutionTimedOut",
         "Undeliverable", "Terminated", "AccessDenied", "InvalidPlatform"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 90.0))


def _wait_for(ctx, read, done, what: str, wanted: float):
    """Read until ``done(value)``; raise naming the last value when the bounded wait runs out."""
    deadline = time.monotonic() + _cap(ctx, wanted)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still not reached, last read {value!r}")
        time.sleep(2)


def _retry_on(codes, fn, attempts: int = 10):
    """``fn()``, retried with backoff while it fails with one of ``codes`` (propagation)."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == attempts - 1:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))
    raise AssertionError("unreachable")


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _drop_profile(iam, name: str) -> None:
    try:
        iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_instance_profile(InstanceProfileName=name)


def _drop_role(iam, name: str) -> None:
    try:
        iam.detach_role_policy(RoleName=name, PolicyArn=_CORE_POLICY)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=name)


def _managed_node(ctx, ssm, ec2, iam, name: str) -> str:
    """One node under its own instance profile, returned once its agent reports Online."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_CORE_POLICY)
    iam.create_instance_profile(InstanceProfileName=name)
    ctx.on_cleanup(_teardown(lambda: _drop_profile(iam, name), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)

    net = ctx.network()
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_NODE_TYPE]}])["InstanceTypeOfferings"]}
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network offers {_NODE_TYPE}: {sorted(offered)!r}"
    image = ssm.get_parameter(Name=_IMAGE_PARAMETER)["Parameter"]["Value"]
    labels = [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]
    # A new instance profile is refused as InvalidParameterValue until EC2 can resolve it.
    launched = _retry_on({"InvalidParameterValue"}, lambda: ec2.run_instances(
        ImageId=image, InstanceType=_NODE_TYPE, MinCount=1, MaxCount=1,
        SubnetId=net.subnets[zones[0]], IamInstanceProfile={"Name": name},
        MetadataOptions={"HttpTokens": "required"},
        TagSpecifications=[{"ResourceType": rt, "Tags": labels} for rt in ("instance", "volume")]))
    instance_id = launched["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _terminate(ec2, instance_id), "InvalidInstanceID.NotFound"))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), f"RunInstances returned {instance_id!r}"

    def _ping():
        found = ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [instance_id]}])["InstanceInformationList"]
        return found[0]["PingStatus"] if found else None

    _wait_for(ctx, _ping, lambda s: s == "Online", "the node's agent coming Online", _ONLINE_WAIT_S)
    return instance_id


def _invocation(ssm, command_id: str, instance_id: str):
    try:
        return ssm.get_command_invocation(CommandId=command_id, InstanceId=instance_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvocationDoesNotExist":
            return None
        raise


def _run(ctx, ssm, instance_id: str, script: str, **extra) -> dict:
    """Send one shell script to the node and return its invocation at a terminal status."""
    sent = ssm.send_command(InstanceIds=[instance_id], DocumentName="AWS-RunShellScript",
                            Parameters={"commands": [script]}, TimeoutSeconds=120, **extra)
    command_id = sent["Command"]["CommandId"]
    assert re.fullmatch(r"[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}", command_id), (
        f"SendCommand returned the command id {command_id!r}")
    return _wait_for(ctx, lambda: _invocation(ssm, command_id, instance_id),
                     lambda i: i is not None and i["Status"] in _DONE,
                     f"command {command_id} finishing", _COMMAND_WAIT_S)


def _keys(s3, bucket: str, prefix: str) -> list:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
    return sorted(o["Key"] for page in pages for o in page.get("Contents", []))


def _drop_bucket(s3, bucket: str) -> None:
    for key in _keys(s3, bucket, ""):
        s3.delete_object(Bucket=bucket, Key=key)
    s3.delete_bucket(Bucket=bucket)


def _absent_for(observe, latency_s: float, *, factor: float = 3.0, floor_s: float = 10.0) -> list:
    """Everything ``observe()`` returned over ``max(floor_s, factor * latency_s)`` seconds."""
    deadline = time.monotonic() + max(floor_s, factor * latency_s)
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(1)


def _output_location(url: str) -> tuple[str, str]:
    """(bucket, key) of a path-style StandardOutputUrl."""
    path = urlparse(url).path.lstrip("/")
    bucket, _, key = path.partition("/")
    return bucket, key


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "dp:api", "plane:data",
      "depends:aws-managed-policy:AmazonSSMManagedInstanceCore")
def run(ctx) -> None:
    """Run Command writes S3 output with the node's instance profile, not the caller's rights: a
    caller who can write the bucket gets no object until the profile itself may s3:PutObject.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/running-commands-console.html
    """
    ssm = ctx.client("ssm")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-rcout-")
    bucket = name.lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))

    s3.put_object(Bucket=bucket, Key="caller/proof", Body=b"written by the caller")
    proof = s3.get_object(Bucket=bucket, Key="caller/proof")["Body"].read()
    assert proof == b"written by the caller", f"the caller's own object read back {proof!r}"

    instance_id = _managed_node(ctx, ssm, ctx.client("ec2"), iam, name)
    first = _run(ctx, ssm, instance_id, "echo first-run", OutputS3BucketName=bucket,
                 OutputS3KeyPrefix="denied")
    assert first["Status"] == "Success", f"the first command ended {first['Status']!r}: {first!r}"
    assert first["StandardOutputContent"] == "first-run\n", (
        f"the first command printed {first['StandardOutputContent']!r}")
    named_bucket, named_key = _output_location(first["StandardOutputUrl"])
    want_prefix = f"denied/{first['CommandId']}/{instance_id}/"
    assert named_bucket == bucket and named_key.startswith(want_prefix), (
        f"StandardOutputUrl names {named_bucket!r} {named_key!r}, expected a key under {want_prefix!r}")

    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/granted/*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="output-upload", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="output-upload"), "NoSuchEntity"))

    # A new role policy takes effect only once IAM has propagated it, so a few sends may be needed.
    landed, second, latency = [], None, 0.0
    for _ in range(5):
        second = _run(ctx, ssm, instance_id, "echo second-run", OutputS3BucketName=bucket,
                      OutputS3KeyPrefix="granted")
        assert second["Status"] == "Success", f"the granted command ended {second!r}"
        started = time.monotonic()
        prefix = f"granted/{second['CommandId']}/{instance_id}/"
        deadline = started + 30.0
        while not landed and time.monotonic() < deadline:
            landed = _keys(s3, bucket, prefix)
            if not landed:
                time.sleep(2)
        latency = time.monotonic() - started
        if landed:
            break
    assert landed, f"no output object arrived under granted/ after the grant; last command {second!r}"
    got_bucket, got_key = _output_location(second["StandardOutputUrl"])
    assert (got_bucket, got_key) == (bucket, next(k for k in landed if k.endswith("/stdout"))), (
        f"StandardOutputUrl names {got_bucket!r} {got_key!r}, objects written were {landed!r}")
    body = s3.get_object(Bucket=bucket, Key=got_key)["Body"].read()
    assert body == b"second-run\n", f"the uploaded stdout holds {body!r}"

    late = _absent_for(lambda: _keys(s3, bucket, "denied/"), latency)
    assert late == [], f"objects appeared under denied/ although the profile could not write: {late!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
