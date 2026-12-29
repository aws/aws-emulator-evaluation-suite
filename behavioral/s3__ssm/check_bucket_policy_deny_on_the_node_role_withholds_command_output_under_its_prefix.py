"""bucket-policy-deny-on-the-node-role-withholds-command-output-under-its-prefix."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bucket-policy-deny-on-the-node-role-withholds-command-output-under-its-prefix"
GROUP = "run-command-output"
SERVICES = ["s3", "ssm"]

_IMAGE_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_CORE_POLICY = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_NODE_TYPE = "t3.micro"
_ONLINE_WAIT_S = 600.0
_COMMAND_WAIT_S = 240.0
_UPLOAD_WAIT_S = 30.0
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


def _absent_for(observe, latency_s: float, *, since: float, factor: float = 3.0,
               floor_s: float) -> list:
    """Everything ``observe()`` returned until ``max(floor_s, factor * latency_s)`` seconds after
    ``since``."""
    deadline = since + max(floor_s, factor * latency_s)
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(1)


def _landed(ctx, ssm, s3, instance_id: str, bucket: str, prefix: str, text: str):
    """Send ``echo text`` with output under ``prefix`` until its stdout object lands (IAM and
    bucket policy changes propagate); return (seconds from finish to object, object body)."""
    for _ in range(5):
        sent = _run(ctx, ssm, instance_id, f"echo {text}", OutputS3BucketName=bucket,
                    OutputS3KeyPrefix=prefix)
        assert sent["Status"] == "Success", f"the command writing to {prefix}/ ended {sent!r}"
        started = time.monotonic()
        where = f"{prefix}/{sent['CommandId']}/{instance_id}/"
        while time.monotonic() < started + _UPLOAD_WAIT_S:
            keys = [k for k in _keys(s3, bucket, where) if k.endswith("/stdout")]
            if keys:
                body = s3.get_object(Bucket=bucket, Key=keys[0])["Body"].read()
                return time.monotonic() - started, body
            time.sleep(2)
    raise AssertionError(f"no stdout object landed under {prefix}/ after five commands")


@tags("axis:negative-delivery", "cap:c3", "cap:c7", "concern:data-plane", "dp:api", "plane:data",
      "depends:aws-managed-policy:AmazonSSMManagedInstanceCore")
def run(ctx) -> None:
    """A bucket policy denying the node's role s3:PutObject on one prefix withholds Run Command output
    there although the profile allows it; another prefix receives it, and lifting the deny restores it.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/running-commands-console.html
    """
    ssm = ctx.client("ssm")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-rcdeny-")
    bucket = name.lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))

    instance_id = _managed_node(ctx, ssm, ctx.client("ec2"), iam, name)
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="output-upload", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="output-upload"), "NoSuchEntity"))
    role_arn = iam.get_role(RoleName=name)["Role"]["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", role_arn), (
        f"GetRole returned the ARN {role_arn!r}")
    deny = {"Version": "2012-10-17", "Statement": [{
        "Sid": "NoNodeWritesUnderBlocked", "Effect": "Deny", "Principal": {"AWS": role_arn},
        "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/blocked/*"}]}
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(deny))
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket_policy(Bucket=bucket), "NoSuchBucket"))
    stored = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    assert stored == deny, f"the bucket policy reads {stored!r}, sent {deny!r}"

    latency, body = _landed(ctx, ssm, s3, instance_id, bucket, "open", "open-run")
    assert body == b"open-run\n", f"the open/ stdout object holds {body!r}"

    held = _run(ctx, ssm, instance_id, "echo blocked-run", OutputS3BucketName=bucket,
                OutputS3KeyPrefix="blocked")
    held_done = time.monotonic()
    assert held["Status"] == "Success", f"the command writing to blocked/ ended {held!r}"
    assert held["StandardOutputContent"] == "blocked-run\n", (
        f"the blocked/ command printed {held['StandardOutputContent']!r}")
    # The window starts at the blocked command's own finish and outlasts any accepted upload delay.
    late = _absent_for(lambda: _keys(s3, bucket, "blocked/"), latency, floor_s=_UPLOAD_WAIT_S,
                       since=held_done)
    assert late == [], f"objects landed under blocked/ despite the bucket policy deny: {late!r}"
    # A later command's output still landing shows the node kept uploading through the window.
    _, body = _landed(ctx, ssm, s3, instance_id, bucket, "open", "after-window")
    assert body == b"after-window\n", f"the later open/ stdout object holds {body!r}"
    late = _keys(s3, bucket, "blocked/")
    assert late == [], f"objects landed under blocked/ after a later upload: {late!r}"

    s3.delete_bucket_policy(Bucket=bucket)
    _, body = _landed(ctx, ssm, s3, instance_id, bucket, "blocked", "blocked-again")
    assert body == b"blocked-again\n", f"with the deny lifted the blocked/ stdout holds {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
