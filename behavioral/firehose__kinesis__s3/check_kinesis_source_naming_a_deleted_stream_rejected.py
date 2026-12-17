"""kinesis-source-naming-a-deleted-stream-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-source-naming-a-deleted-stream-rejected"
GROUP = "kinesis-source"
SERVICES = ["firehose", "kinesis", "s3"]

_TAG = "kinesis-source-deleted-stream"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _drop_stream(fh, name: str, budget_s: float = 45.0) -> None:
    """Delete the delivery stream and wait until it is gone, so its role outlives it."""
    try:
        fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            fh.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"delivery stream {name!r} still present {budget_s:.0f}s after delete")
        time.sleep(2)


def _kinesis_stream(ctx, kinesis, label: str) -> tuple[str, str]:
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    kinesis.create_stream(StreamName=name, ShardCount=1)
    ctx.on_cleanup(
        _teardown(
            lambda: kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    kinesis.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    kinesis.add_tags_to_stream(StreamName=name, Tags={"sim2real": _TAG})
    arn = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamARN"]
    assert re.fullmatch(
        rf"arn:[^:]+:kinesis:{re.escape(ctx.region)}:{ctx.account}:stream/{re.escape(name)}", arn
    ), f"StreamARN is not arn:<partition>:kinesis:<region>:<account>:stream/<name>: {arn!r}"
    return name, arn


def _create(fh, name: str, role_arn: str, stream_arn: str, bucket_arn: str):
    """One CreateDeliveryStream naming ``stream_arn`` as the source."""
    return fh.create_delivery_stream(
        DeliveryStreamName=name,
        DeliveryStreamType="KinesisStreamAsSource",
        KinesisStreamSourceConfiguration={"KinesisStreamARN": stream_arn, "RoleARN": role_arn},
        ExtendedS3DestinationConfiguration={
            "RoleARN": role_arn,
            "BucketARN": bucket_arn,
            "BufferingHints": {"SizeInMBs": 1, "IntervalInSeconds": 60},
        },
        Tags=[{"Key": "sim2real", "Value": _TAG}],
    )


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """A Kinesis-sourced delivery stream naming a Kinesis stream that was deleted is refused with
    InvalidArgumentException and is not created, while the same request naming a live stream is.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    kinesis = ctx.client("kinesis")
    fh = ctx.client("firehose")

    _, live_arn = _kinesis_stream(ctx, kinesis, "fhlive")
    gone_name, gone_arn = _kinesis_stream(ctx, kinesis, "fhgone")
    partition = live_arn.split(":")[1]

    bucket = ctx.unique_name("sim2real-xsvc-fhgone-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": _TAG}]})
    bucket_arn = f"arn:{partition}:s3:::{bucket}"

    role_name = ctx.unique_name("sim2real-xsvc-fhgone-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "firehose.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"sts:ExternalId": ctx.account}},
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _TAG}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"CreateRole returned an ARN not of the form arn:<partition>:iam::<account>:role/<name>: {role_arn!r}"
    )
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:AbortMultipartUpload", "s3:GetBucketLocation", "s3:GetObject",
                           "s3:ListBucket", "s3:ListBucketMultipartUploads", "s3:PutObject"],
                "Resource": [bucket_arn, f"{bucket_arn}/*"],
            },
            {
                "Effect": "Allow",
                "Action": ["kinesis:DescribeStream", "kinesis:GetShardIterator",
                           "kinesis:GetRecords", "kinesis:ListShards"],
                "Resource": [live_arn, gone_arn],
            },
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="read-and-write",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="read-and-write"),
            "NoSuchEntity",
        )
    )

    # Positive control: the live stream is accepted once the new role is assumable.
    control = ctx.unique_name("sim2real-xsvc-fhok-")
    unassumable = f"Firehose is unable to assume role {role_arn}. Please check the role provided."
    last = None
    for attempt in range(10):
        try:
            _create(fh, control, role_arn, live_arn, bucket_arn)
        except ClientError as exc:
            last = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            if last != ("InvalidArgumentException", unassumable):
                raise
            time.sleep(min(2.0 * 1.6**attempt, 15.0))
            continue
        ctx.on_cleanup(lambda: _drop_stream(fh, control))
        last = None
        break
    assert last is None, f"control create naming the live stream never succeeded: {last!r}"

    kinesis.delete_stream(StreamName=gone_name, EnforceConsumerDeletion=True)
    kinesis.get_waiter("stream_not_exists").wait(
        StreamName=gone_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    refused_name = ctx.unique_name("sim2real-xsvc-fhno-")
    try:
        accepted = _create(fh, refused_name, role_arn, gone_arn, bucket_arn)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(lambda: _drop_stream(fh, refused_name))
        raise AssertionError(f"create naming the deleted stream was accepted: {accepted!r}")
    want = ("InvalidArgumentException", f"Stream {gone_name} under account {ctx.account} not found.")
    assert got == want, f"create naming the deleted stream answered {got!r}, expected {want!r}"
    absent = _refusal(lambda: fh.describe_delivery_stream(DeliveryStreamName=refused_name))
    want_absent = ("ResourceNotFoundException", f"Firehose under account {ctx.account} not found.")
    assert absent == want_absent, f"refused stream should not exist; describe gave {absent!r}"

    status = None
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        status = fh.describe_delivery_stream(DeliveryStreamName=control)[
            "DeliveryStreamDescription"
        ]["DeliveryStreamStatus"]
        if status in ("ACTIVE", "CREATING_FAILED"):
            break
        time.sleep(2)
    assert status == "ACTIVE", f"control stream naming the live stream ended {status!r}"
    _drop_stream(fh, control, budget_s=240.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
