"""cloudwatch-logging-enabled-without-log-group-name-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudwatch-logging-enabled-without-log-group-name-rejected"
GROUP = "validation"
SERVICES = ["firehose"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the given not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, but it succeeded: {result!r}")


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _delivery_role(ctx, iam, bucket: str, log_group: str) -> str:
    """A role Firehose may assume, allowed to write to the bucket and the log group only."""
    role = ctx.unique_name("sim2real-fh-cwl-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "firehose.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"sts:ExternalId": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket",
                           "s3:AbortMultipartUpload", "s3:ListBucketMultipartUploads"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            },
            {
                "Effect": "Allow",
                "Action": ["logs:PutLogEvents"],
                "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{log_group}:*",
            },
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="delivery", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="delivery"), "NoSuchEntity"))
    return arn


def _create_when_role_visible(fh, **kwargs) -> dict:
    """CreateDeliveryStream, retried while a new role is not yet assumable by Firehose."""
    delay = 2.0
    for attempt in range(10):
        try:
            return fh.create_delivery_stream(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidArgumentException" or "role" not in err.get("Message", "").lower():
                raise
            if attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _delete_stream_and_wait(fh, name: str) -> None:
    """Delete the stream, then poll until it is gone so its role and bucket outlive it."""
    try:
        fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        try:
            fh.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"stream {name!r} was still present 240 s after its delete")


def _wait_active(fh, name: str) -> dict:
    """Poll the stream to a terminal status and return its description."""
    deadline = time.monotonic() + 180
    while True:
        desc = fh.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]
        if desc["DeliveryStreamStatus"] in ("ACTIVE", "CREATING_FAILED"):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"stream still {desc['DeliveryStreamStatus']!r} after 180 s")
        time.sleep(2)


def _stream_names(fh) -> set[str]:
    names: set[str] = set()
    start = None
    while True:
        kwargs = {"Limit": 100}
        if start:
            kwargs["ExclusiveStartDeliveryStreamName"] = start
        page = fh.list_delivery_streams(**kwargs)
        names.update(page["DeliveryStreamNames"])
        if not page.get("HasMoreDeliveryStreams") or not page["DeliveryStreamNames"]:
            return names
        start = page["DeliveryStreamNames"][-1]


def _destination(role_arn: str, bucket: str, logging: dict) -> dict:
    return {
        "RoleARN": role_arn,
        "BucketARN": f"arn:aws:s3:::{bucket}",
        "BufferingHints": {"SizeInMBs": 1, "IntervalInSeconds": 60},
        "CloudWatchLoggingOptions": logging,
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Enabling CloudWatch logging on an S3 destination without LogGroupName is refused at
    create and no stream appears, while the same options naming a log group create one.

    Reference: https://docs.aws.amazon.com/firehose/latest/APIReference/API_CloudWatchLoggingOptions.html
    """
    fh = ctx.client("firehose")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    bucket = ctx.unique_name("sim2real-fh-cwl-")
    create_args = {"Bucket": bucket}
    # us-east-1 is the S3 default Region and refuses an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))

    log_group = ctx.unique_name("/sim2real/fh-cwl-")
    log_stream = "S3Delivery"
    logs.create_log_group(logGroupName=log_group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: logs.delete_log_group(logGroupName=log_group), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=log_group, logStreamName=log_stream)

    role_arn = _delivery_role(ctx, iam, bucket, log_group)

    control = ctx.unique_name("sim2real-fh-cwl-ok-")
    ctx.on_cleanup(lambda: _delete_stream_and_wait(fh, control))
    _create_when_role_visible(
        fh, DeliveryStreamName=control, DeliveryStreamType="DirectPut", Tags=_TAG,
        ExtendedS3DestinationConfiguration=_destination(role_arn, bucket, {
            "Enabled": True, "LogGroupName": log_group, "LogStreamName": log_stream,
        }),
    )
    described = _wait_active(fh, control)
    assert described["DeliveryStreamStatus"] == "ACTIVE", (
        f"the control stream ended {described['DeliveryStreamStatus']!r}, expected 'ACTIVE'"
    )
    stored = described["Destinations"][0]["ExtendedS3DestinationDescription"]["CloudWatchLoggingOptions"]
    assert stored == {"Enabled": True, "LogGroupName": log_group, "LogStreamName": log_stream}, (
        f"the control stream stored logging options {stored!r}, expected the group and stream sent"
    )

    refused = ctx.unique_name("sim2real-fh-cwl-bad-")
    ctx.on_cleanup(lambda: _delete_stream_and_wait(fh, refused))
    got = _refusal(lambda: fh.create_delivery_stream(
        DeliveryStreamName=refused, DeliveryStreamType="DirectPut", Tags=_TAG,
        ExtendedS3DestinationConfiguration=_destination(role_arn, bucket, {
            "Enabled": True, "LogStreamName": log_stream,
        }),
    ))
    expected = (
        "InvalidArgumentException",
        "CloudWatch Log Group Name is required if CloudWatch Logging is enabled",
    )
    assert got == expected, f"logging enabled without a group was answered {got!r}, expected {expected!r}"

    names = _stream_names(fh)
    assert control in names, "the control stream is missing from ListDeliveryStreams"
    assert refused not in names, "the refused stream name is listed: the create took effect"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
