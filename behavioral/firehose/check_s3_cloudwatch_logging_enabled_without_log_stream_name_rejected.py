"""s3-cloudwatch-logging-enabled-without-log-stream-name-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-cloudwatch-logging-enabled-without-log-stream-name-rejected"
GROUP = "logging-options"
SERVICES = ["firehose"]

_LOG_STREAM = "S3Delivery"
_MISSING_STREAM_MESSAGE = "CloudWatch Log Stream Name is required if CloudWatch Logging is enabled"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _clear_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})


def _bucket(ctx) -> str:
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-fhlog-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def _drop() -> None:
        _clear_bucket(s3, name)
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(_drop, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _log_group(ctx) -> str:
    logs = ctx.client("logs")
    name = ctx.unique_name("/sim2real/fhlog-")
    logs.create_log_group(logGroupName=name, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException"
    ))
    return name


def _role(ctx, bucket: str, group: str) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-fhlog-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "firehose.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetBucketLocation", "s3:ListBucket", "s3:PutObject",
                           "s3:AbortMultipartUpload"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            },
            {
                "Effect": "Allow",
                "Action": ["logs:PutLogEvents"],
                "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}:*",
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="deliver", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="deliver"), "NoSuchEntity"
    ))
    return arn


def _gone(firehose, name: str) -> None:
    firehose.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            firehose.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"delivery stream {name!r} still described 180 s after its delete")


def _config(bucket: str, role_arn: str, logging: dict) -> dict:
    return {
        "RoleARN": role_arn,
        "BucketARN": f"arn:aws:s3:::{bucket}",
        "BufferingHints": {"SizeInMBs": 1, "IntervalInSeconds": 60},
        "CloudWatchLoggingOptions": logging,
    }


def _stream_names(firehose) -> set[str]:
    """Every stream name in the Region, following ExclusiveStartDeliveryStreamName pages."""
    names: set[str] = set()
    start = None
    while True:
        kwargs = {"Limit": 100}
        if start:
            kwargs["ExclusiveStartDeliveryStreamName"] = start
        page = firehose.list_delivery_streams(**kwargs)
        batch = page["DeliveryStreamNames"]
        names.update(batch)
        if not page["HasMoreDeliveryStreams"] or not batch:
            return names
        start = batch[-1]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An S3 destination with CloudWatch logging enabled and a log group but no LogStreamName is
    refused and no stream exists; the same request naming the log stream creates the stream.

    Reference: https://docs.aws.amazon.com/firehose/latest/APIReference/API_CloudWatchLoggingOptions.html
    """
    firehose = ctx.client("firehose")
    bucket = _bucket(ctx)
    group = _log_group(ctx)
    role_arn = _role(ctx, bucket, group)

    refused = ctx.unique_name("sim2real-fhlog-bad-")
    ctx.on_cleanup(_teardown(lambda: _gone(firehose, refused), "ResourceNotFoundException"))
    code, message = _refusal(lambda: firehose.create_delivery_stream(
        DeliveryStreamName=refused,
        DeliveryStreamType="DirectPut",
        S3DestinationConfiguration=_config(
            bucket, role_arn, {"Enabled": True, "LogGroupName": group}
        ),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    ))
    assert (code, message) == ("InvalidArgumentException", _MISSING_STREAM_MESSAGE), (
        f"enabled CloudWatch logging without LogStreamName was refused with {code!r}: {message!r}"
    )
    listed = _stream_names(firehose)
    assert refused not in listed, (
        f"the refused stream {refused!r} is listed by ListDeliveryStreams after its refusal"
    )

    # Control: the identical request with the log stream named is accepted, retried only while
    # the new role propagates.
    good = ctx.unique_name("sim2real-fhlog-ok-")
    ctx.on_cleanup(_teardown(lambda: _gone(firehose, good), "ResourceNotFoundException"))
    logging = {"Enabled": True, "LogGroupName": group, "LogStreamName": _LOG_STREAM}
    for attempt in range(10):
        try:
            firehose.create_delivery_stream(
                DeliveryStreamName=good,
                DeliveryStreamType="DirectPut",
                S3DestinationConfiguration=_config(bucket, role_arn, logging),
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidArgumentException" or "assume role" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 10))

    deadline = time.monotonic() + 240
    while True:
        desc = firehose.describe_delivery_stream(DeliveryStreamName=good)["DeliveryStreamDescription"]
        if desc["DeliveryStreamStatus"] == "ACTIVE":
            break
        assert desc["DeliveryStreamStatus"] == "CREATING", (
            f"the control stream reached {desc['DeliveryStreamStatus']!r} instead of ACTIVE"
        )
        assert time.monotonic() < deadline, "the control stream was not ACTIVE within 240 s"
        time.sleep(2)
    options = desc["Destinations"][0]["ExtendedS3DestinationDescription"]["CloudWatchLoggingOptions"]
    assert options == logging, (
        f"the control stream reports CloudWatchLoggingOptions {options!r}, expected {logging!r}"
    )
    listed = _stream_names(firehose)
    assert good in listed and refused not in listed, (
        f"ListDeliveryStreams shows the control: {good in listed!r}, the refused stream: "
        f"{refused in listed!r}; expected only the control"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
