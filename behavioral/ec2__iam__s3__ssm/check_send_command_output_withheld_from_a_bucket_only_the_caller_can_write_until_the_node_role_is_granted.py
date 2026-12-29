"""send-command-output-withheld-from-a-bucket-only-the-caller-can-write-until-the-node-role-is-granted."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-command-output-withheld-from-a-bucket-only-the-caller-can-write-until-the-node-role-is-granted"
GROUP = "run-command-output"
SERVICES = ["ec2", "iam", "s3", "ssm"]

_IMAGE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_CORE = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_SIZE = "t3.micro"
_PREFIX = "node-output"
_FINAL = frozenset({"Success", "Failed", "Cancelled", "TimedOut"})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _left(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 60.0))


def _retrying(fn, codes: tuple[str, ...], attempts: int = 10):
    """Call ``fn`` until it is not refused with one of ``codes`` (IAM propagation), with backoff."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == attempts - 1:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 15.0))
    raise AssertionError("unreachable")


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    for attached in iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]:
        iam.detach_role_policy(RoleName=name, PolicyArn=attached["PolicyArn"])
    iam.delete_role(RoleName=name)


def _drop_profile(iam, name: str) -> None:
    for role in iam.get_instance_profile(InstanceProfileName=name)["InstanceProfile"]["Roles"]:
        iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=role["RoleName"])
    iam.delete_instance_profile(InstanceProfileName=name)


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _terminate(ec2, instance_id: str, budget_s: float = 300.0) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": int(budget_s / 2)})


def _drop_group(ec2, group_id: str) -> None:
    for attempt in range(8):
        try:
            ec2.delete_security_group(GroupId=group_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 7:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))


def _bucket(ctx, s3, prefix: str) -> str:
    name = ctx.unique_name(prefix).lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _grant(iam, role: str, writable: list[str]) -> None:
    iam.put_role_policy(RoleName=role, PolicyName="output-writer", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "s3:PutObject",
            "Resource": [f"arn:aws:s3:::{b}/{_PREFIX}/*" for b in writable]}]}))


def _node(ctx, ec2, iam, ssm, writable: list[str]) -> tuple[str, str]:
    """One managed node whose role may put objects only under the output prefix of ``writable``."""
    role = ctx.unique_name("sim2real-xsvc-noderole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_CORE)
    _grant(iam, role, writable)
    iam.create_instance_profile(InstanceProfileName=role)
    ctx.on_cleanup(_teardown(lambda: _drop_profile(iam, role), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=role, RoleName=role)

    net = ctx.network()
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_SIZE]}])["InstanceTypeOfferings"]}
    open_zones = {z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]}
    zones = sorted(offered & open_zones & set(net.availability_zones))
    assert zones, f"no zone of the network offers {_SIZE}: {sorted(offered)!r}"

    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-nodesg-"), Description="sim2real node, no ingress",
        VpcId=net.vpc_id, TagSpecifications=[{"ResourceType": "security-group",
                                              "Tags": [{"Key": "sim2real", "Value": CHECK}]}])["GroupId"]
    ctx.on_cleanup(_teardown(lambda: _drop_group(ec2, group), "InvalidGroup.NotFound"))

    image = ssm.get_parameter(Name=_IMAGE_PARAM)["Parameter"]["Value"]
    labels = [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK},
                                              {"Key": "Name", "Value": role}]}
              for kind in ("instance", "volume")]
    launched = _retrying(lambda: ec2.run_instances(
        ImageId=image, InstanceType=_SIZE, MinCount=1, MaxCount=1,
        SubnetId=net.subnets[zones[0]], SecurityGroupIds=[group],
        IamInstanceProfile={"Name": role}, TagSpecifications=labels,
        MetadataOptions={"HttpTokens": "required"},
    ), ("InvalidParameterValue",))
    instance_id = launched["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _terminate(ec2, instance_id), "InvalidInstanceID.NotFound"))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), f"instance id form: {instance_id!r}"

    deadline = time.monotonic() + _left(ctx, 480)
    while True:
        info = ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [instance_id]}])["InstanceInformationList"]
        if info and info[0].get("PingStatus") == "Online":
            return instance_id, role
        assert time.monotonic() < deadline, f"the node's agent never came Online: {info!r}"
        time.sleep(2)


def _invocation(ssm, command_id: str, instance_id: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        try:
            got = ssm.get_command_invocation(CommandId=command_id, InstanceId=instance_id)
            if got["Status"] in _FINAL:
                return got
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvocationDoesNotExist":
                raise
            got = None
        assert time.monotonic() < deadline, f"invocation not final: {got and got['Status']!r}"
        time.sleep(2)


def _stdout_key(s3, bucket: str, prefix: str, budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        keys = [o["Key"] for o in s3.list_objects_v2(Bucket=bucket, Prefix=prefix).get("Contents", [])]
        found = [k for k in keys if k.endswith("/stdout")]
        if found:
            return found[0]
        assert time.monotonic() < deadline, f"no stdout object under {prefix!r}; keys {keys!r}"
        time.sleep(2)


def _send(ssm, instance_id: str, bucket: str, marker: str) -> str:
    command_id = ssm.send_command(
        InstanceIds=[instance_id], DocumentName="AWS-RunShellScript",
        Parameters={"commands": [f"echo {marker}"]}, TimeoutSeconds=120,
        OutputS3BucketName=bucket, OutputS3KeyPrefix=_PREFIX,
    )["Command"]["CommandId"]
    assert re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", command_id), (
        f"command id has an unexpected form: {command_id!r}")
    return command_id


def _objects(s3, bucket: str, prefix: str) -> list[str]:
    return [o["Key"] for o in s3.list_objects_v2(Bucket=bucket, Prefix=prefix).get("Contents", [])]


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "depends:aws-managed-policy:AmazonSSMManagedInstanceCore", "dp:api", "plane:data")
def run(ctx) -> None:
    """Command output never reaches a bucket the caller can write but the node's role cannot,
    while the same command's output reaches a bucket the role may write; granting the role fixes it.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/setup-instance-profile.html
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    ssm = ctx.client("ssm")
    open_bucket = _bucket(ctx, s3, "sim2real-xsvc-nodeok-")
    held_bucket = _bucket(ctx, s3, "sim2real-xsvc-nodeheld-")
    instance_id, role = _node(ctx, ec2, iam, ssm, [open_bucket])

    caller_key = "caller-written"
    s3.put_object(Bucket=held_bucket, Key=caller_key, Body=b"the caller may write here")
    assert _objects(s3, held_bucket, caller_key) == [caller_key], "the caller could not write the bucket"

    marker = ctx.unique_name("node-marker-")
    held_id = _send(ssm, instance_id, held_bucket, marker)
    open_id = _send(ssm, instance_id, open_bucket, marker)
    # L runs from the control's send to its stdout object in the writable bucket
    origin = time.monotonic()
    key = _stdout_key(s3, open_bucket, f"{_PREFIX}/{open_id}/{instance_id}/", _left(ctx, 300))
    latency = time.monotonic() - origin
    body = s3.get_object(Bucket=open_bucket, Key=key)["Body"].read().decode()
    assert body.strip() == marker, f"the writable bucket's stdout holds {body!r}"
    for command_id in (held_id, open_id):
        done = _invocation(ssm, command_id, instance_id, _left(ctx, 180))
        assert (done["Status"], done["StandardOutputContent"].strip()) == ("Success", marker), (
            f"invocation ended {done['Status']!r} with stdout {done['StandardOutputContent']!r}")

    # the held command was sent first; hold its bucket empty for max(10 s, 3L) from the same origin
    window_end = origin + max(10.0, 3.0 * latency)
    leaked = _objects(s3, held_bucket, f"{_PREFIX}/")
    while not leaked and time.monotonic() < window_end:
        time.sleep(1)
        leaked = _objects(s3, held_bucket, f"{_PREFIX}/")
    assert leaked == [], f"output reached the bucket the node role cannot write: {leaked!r}"
    held_key = key.replace(f"/{open_id}/", f"/{held_id}/", 1)
    try:
        s3.head_object(Bucket=held_bucket, Key=held_key)
        missing = None
    except ClientError as exc:
        missing = exc.response["Error"]["Code"]
    assert missing == "404", f"HeadObject on the held command's stdout key answered {missing!r}"

    _grant(iam, role, [open_bucket, held_bucket])
    # a new grant reaches the node's role sessions only after IAM propagates, so resend bounded
    retry_id, landed = None, []
    for attempt in range(6):
        retry_id = _send(ssm, instance_id, held_bucket, marker)
        _invocation(ssm, retry_id, instance_id, _left(ctx, 180))
        deadline = time.monotonic() + max(10.0, 3.0 * latency)
        while not landed and time.monotonic() < deadline:
            landed = [k for k in _objects(s3, held_bucket, f"{_PREFIX}/{retry_id}/")
                      if k.endswith("/stdout")]
            time.sleep(1)
        if landed:
            break
        time.sleep(min(5.0 * 2 ** attempt, 30.0))
    assert landed, "output never reached the bucket after the node role was granted it"
    body = s3.get_object(Bucket=held_bucket, Key=landed[0])["Body"].read().decode()
    assert body.strip() == marker, f"the granted bucket's stdout holds {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
