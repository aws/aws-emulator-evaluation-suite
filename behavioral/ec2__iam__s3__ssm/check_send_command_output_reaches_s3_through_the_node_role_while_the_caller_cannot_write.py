"""send-command-output-reaches-s3-through-the-node-role-while-the-caller-cannot-write."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-command-output-reaches-s3-through-the-node-role-while-the-caller-cannot-write"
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


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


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


def _node(ctx, ec2, iam, ssm, writable: list[str]) -> str:
    """One managed node whose role may put objects only under the output prefix of ``writable``."""
    role = ctx.unique_name("sim2real-xsvc-noderole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_CORE)
    iam.put_role_policy(RoleName=role, PolicyName="output-writer", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "s3:PutObject",
            "Resource": [f"arn:aws:s3:::{b}/{_PREFIX}/*" for b in writable]}]}))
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
            return instance_id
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "depends:aws-managed-policy:AmazonSSMManagedInstanceCore", "dp:api", "plane:data")
def run(ctx) -> None:
    """A caller refused every S3 write sends a command whose output still lands in the bucket:
    the object is written by the managed node, never under the caller's own permissions.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/setup-instance-profile.html
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    ssm = ctx.client("ssm")
    sts = ctx.client("sts")
    bucket = _bucket(ctx, s3, "sim2real-xsvc-nodeout-")
    instance_id = _node(ctx, ec2, iam, ssm, [bucket])

    caller_role = ctx.unique_name("sim2real-xsvc-sender-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    caller_arn = iam.create_role(RoleName=caller_role, AssumeRolePolicyDocument=json.dumps(trust),
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, caller_role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=caller_role, PolicyName="run-command-only", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Resource": "*",
            "Action": ["ssm:SendCommand", "ssm:GetCommandInvocation", "sts:GetCallerIdentity"]}]}))
    session = ctx.unique_name("sender-")
    granted = _retrying(lambda: sts.assume_role(RoleArn=caller_arn, RoleSessionName=session),
                        ("AccessDenied",))["Credentials"]
    creds = {"aws_access_key_id": granted["AccessKeyId"],
             "aws_secret_access_key": granted["SecretAccessKey"],
             "aws_session_token": granted["SessionToken"]}
    caller_s3 = ctx.client("s3", creds=creds)
    caller_ssm = ctx.client("ssm", creds=creds)
    caller_sts = ctx.client("sts", creds=creds)
    who = caller_sts.get_caller_identity()["Arn"]
    assert who.endswith(f":assumed-role/{caller_role}/{session}"), f"caller identity {who!r}"

    probe_key = f"{_PREFIX}/caller-probe"
    refused = _error(lambda: caller_s3.put_object(Bucket=bucket, Key=probe_key, Body=b"x"))
    partition = who.split(":")[1]
    assert refused == ("AccessDenied", (
        f"User: {who} is not authorized to perform: s3:PutObject on resource: "
        f"\"arn:{partition}:s3:::{bucket}/{probe_key}\" because no identity-based policy allows "
        "the s3:PutObject action")), f"the caller's own PutObject answered {refused!r}"

    marker = ctx.unique_name("written-by-node-")
    sent = _retrying(lambda: caller_ssm.send_command(
        InstanceIds=[instance_id], DocumentName="AWS-RunShellScript",
        Parameters={"commands": [f"echo {marker}"]}, TimeoutSeconds=120,
        OutputS3BucketName=bucket, OutputS3KeyPrefix=_PREFIX,
    ), ("AccessDeniedException",))["Command"]
    command_id = sent["CommandId"]
    assert re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", command_id), (
        f"command id has an unexpected form: {command_id!r}")
    assert (sent["OutputS3BucketName"], sent["OutputS3KeyPrefix"]) == (bucket, _PREFIX), (
        f"command echoes output target {(sent['OutputS3BucketName'], sent['OutputS3KeyPrefix'])!r}")
    done = _invocation(caller_ssm, command_id, instance_id, _left(ctx, 180))
    assert done["Status"] == "Success", f"invocation ended {done['Status']!r}"

    key = _stdout_key(s3, bucket, f"{_PREFIX}/{command_id}/{instance_id}/", _left(ctx, 120))
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode()
    assert body.strip() == marker, f"the stdout object holds {body!r}, expected {marker!r}"
    keys = [o["Key"] for o in s3.list_objects_v2(Bucket=bucket, Prefix=probe_key).get("Contents", [])]
    assert keys == [], f"the caller's refused probe object exists: {keys!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
