"""list-delivery-streams-under-a-resource-tag-condition-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-delivery-streams-under-a-resource-tag-condition-denied"
GROUP = "access-control"
SERVICES = ["firehose", "iam"]

# A stream deletes in the background; the run deletes it in-band and cleanup only backs that up.
_CLEANUP_WAIT_S = 45.0
_DELETE_WAIT_S = 240.0

_TAG_KEY = "sim2real-access"
_POLICY = "tag-scoped-reads"


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but succeeded: {got!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for attempt in range(8):
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 8))


def _delete_stream(firehose, name: str, budget_s: float) -> None:
    """Delete the stream and wait until it is gone, so its role and bucket outlive it."""
    try:
        firehose.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            firehose.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"stream {name!r} still described {budget_s:.0f} s after its delete")


def _role(ctx, iam, partition: str, prefix: str, trust: dict) -> tuple[str, str]:
    name = ctx.unique_name(prefix)[:64]
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    want = f"arn:{partition}:iam::{ctx.account}:role/{name}"
    assert arn == want, f"CreateRole answered ARN {arn!r}, expected {want!r}"
    return name, arn


def _put_inline(ctx, iam, role: str, policy_name: str, doc: dict) -> None:
    iam.put_role_policy(RoleName=role, PolicyName=policy_name, PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy_name), "NoSuchEntity"))


def _stream(ctx, firehose, iam, s3, partition: str, value: str) -> str:
    """An ACTIVE DirectPut stream into the check's own bucket, tagged ``_TAG_KEY=value``."""
    bucket = ctx.unique_name("sim2real-xsvc-fhtag-").lower()[:63]
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # us-east-1 takes no LocationConstraint
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    writer, writer_arn = _role(ctx, iam, partition, "sim2real-xsvc-fhtag-w-", {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "firehose.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"sts:ExternalId": ctx.account}},
        }],
    })
    _put_inline(ctx, iam, writer, "write-bucket", {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket",
                       "s3:AbortMultipartUpload", "s3:ListBucketMultipartUploads"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    })

    name = ctx.unique_name("sim2real-xsvc-fhtag-")[:64]
    for attempt in range(10):
        try:
            firehose.create_delivery_stream(
                DeliveryStreamName=name, DeliveryStreamType="DirectPut",
                ExtendedS3DestinationConfiguration={
                    "RoleARN": writer_arn, "BucketARN": f"arn:aws:s3:::{bucket}",
                    "BufferingHints": {"SizeInMBs": 1, "IntervalInSeconds": 60},
                },
                Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": _TAG_KEY, "Value": value}],
            )
            break
        except ClientError as exc:
            # The writer role is not yet assumable right after it is created.
            if exc.response["Error"]["Code"] != "InvalidArgumentException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda: _delete_stream(firehose, name, _CLEANUP_WAIT_S))
    deadline = time.monotonic() + 240
    while True:
        status = firehose.describe_delivery_stream(
            DeliveryStreamName=name)["DeliveryStreamDescription"]["DeliveryStreamStatus"]
        if status == "ACTIVE":
            return name
        assert status == "CREATING", f"stream {name!r} reached status {status!r}, not ACTIVE"
        assert time.monotonic() < deadline, f"stream {name!r} still {status!r} after 240 s"
        time.sleep(2)


def _until_allowed(fn, what: str):
    """Call ``fn`` until IAM stops answering AccessDenied for a policy just written."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDenied", "AccessDeniedException"):
                raise
            if attempt == 9:
                raise AssertionError(f"{what} was still denied after 10 attempts: {exc}") from exc
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _all_stream_names(firehose) -> list[str]:
    names: list[str] = []
    kwargs: dict = {"Limit": 100}
    while True:
        page = firehose.list_delivery_streams(**kwargs)
        names.extend(page["DeliveryStreamNames"])
        if not page["HasMoreDeliveryStreams"] or not page["DeliveryStreamNames"]:
            return names
        kwargs["ExclusiveStartDeliveryStreamName"] = page["DeliveryStreamNames"][-1]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A tag-conditioned allow grants DescribeDeliveryStream on a matching stream but never
    ListDeliveryStreams, which is denied with AccessDeniedException until allowed without one.
    """
    firehose = ctx.client("firehose")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    sts = ctx.client("sts")

    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    value = ctx.unique_name("team-")
    stream = _stream(ctx, firehose, iam, s3, partition, value)

    caller, caller_arn = _role(ctx, iam, partition, "sim2real-xsvc-fhtag-c-", {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    })
    tag_scoped = {
        "Effect": "Allow",
        "Action": ["firehose:DescribeDeliveryStream", "firehose:ListDeliveryStreams"],
        "Resource": "*",
        "Condition": {"StringEquals": {f"aws:ResourceTag/{_TAG_KEY}": value}},
    }
    _put_inline(ctx, iam, caller, _POLICY, {"Version": "2012-10-17", "Statement": [tag_scoped]})

    session = "sim2real-tag-reader"
    assumed = _until_allowed(lambda: sts.assume_role(
        RoleArn=caller_arn, RoleSessionName=session, DurationSeconds=900),
        "AssumeRole on the caller role")
    creds = assumed["Credentials"]
    session_arn = assumed["AssumedRoleUser"]["Arn"]
    want_session = f"arn:{partition}:sts::{ctx.account}:assumed-role/{caller}/{session}"
    assert session_arn == want_session, (
        f"AssumeRole answered session ARN {session_arn!r}, expected {want_session!r}")
    as_caller = ctx.client("firehose", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    # Positive control: the same statement's tag condition matches the stream's own tag.
    described = _until_allowed(
        lambda: as_caller.describe_delivery_stream(DeliveryStreamName=stream),
        "DescribeDeliveryStream on the tagged stream")
    got_name = described["DeliveryStreamDescription"]["DeliveryStreamName"]
    assert got_name == stream, f"DescribeDeliveryStream answered for {got_name!r}, not {stream!r}"

    # ListDeliveryStreams names no stream, so no resource tag exists for the condition to match.
    got = _refusal(lambda: as_caller.list_delivery_streams(Limit=10))
    expected = (
        "AccessDeniedException",
        f"User: {session_arn} is not authorized to perform: firehose:ListDeliveryStreams "
        f"because no identity-based policy allows the firehose:ListDeliveryStreams action",
    )
    assert got == expected, (
        f"ListDeliveryStreams under a tag-conditioned allow answered {got!r}, expected {expected!r}")

    # Restore: the identical call succeeds once an allow carries no tag condition.
    iam.put_role_policy(RoleName=caller, PolicyName=_POLICY, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [tag_scoped, {
            "Effect": "Allow", "Action": "firehose:ListDeliveryStreams", "Resource": "*",
        }],
    }))
    _until_allowed(lambda: as_caller.list_delivery_streams(Limit=10), "ListDeliveryStreams")
    names = _all_stream_names(as_caller)
    assert stream in names, (
        f"ListDeliveryStreams, now allowed, did not list the check's stream among {len(names)} names")

    # Delete in-band so the bucket and role outlive the stream's background delete.
    _delete_stream(firehose, stream, _DELETE_WAIT_S)

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
