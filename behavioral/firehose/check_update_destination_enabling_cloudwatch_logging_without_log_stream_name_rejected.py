"""update-destination-enabling-cloudwatch-logging-without-log-stream-name-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-destination-enabling-cloudwatch-logging-without-log-stream-name-rejected"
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
    name = ctx.unique_name("sim2real-fhuplog-")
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
    name = ctx.unique_name("/sim2real/fhuplog-")
    logs.create_log_group(logGroupName=name, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException"
    ))
    return name


def _role(ctx, bucket: str, group: str) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-fhuplog-role-")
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


def _settled(firehose, name: str) -> dict:
    """The stream description once it is ACTIVE."""
    deadline = time.monotonic() + 240
    while True:
        desc = firehose.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]
        status = desc["DeliveryStreamStatus"]
        if status == "ACTIVE":
            return desc
        assert status in ("CREATING", "UPDATING"), f"stream {name!r} reached {status!r}"
        assert time.monotonic() < deadline, f"stream {name!r} still {status!r} after 240 s"
        time.sleep(2)


def _logging(desc: dict) -> dict:
    return desc["Destinations"][0]["ExtendedS3DestinationDescription"]["CloudWatchLoggingOptions"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateDestination enabling CloudWatch logging with a log group but no LogStreamName is refused
    and leaves logging off at the same version; naming the log stream enables it.

    Reference: https://docs.aws.amazon.com/firehose/latest/APIReference/API_CloudWatchLoggingOptions.html
    """
    firehose = ctx.client("firehose")
    bucket = _bucket(ctx)
    group = _log_group(ctx)
    role_arn = _role(ctx, bucket, group)

    name = ctx.unique_name("sim2real-fhuplog-")
    ctx.on_cleanup(_teardown(lambda: _gone(firehose, name), "ResourceNotFoundException"))
    destination = {
        "RoleARN": role_arn,
        "BucketARN": f"arn:aws:s3:::{bucket}",
        "BufferingHints": {"SizeInMBs": 1, "IntervalInSeconds": 60},
    }
    for attempt in range(10):
        try:
            firehose.create_delivery_stream(
                DeliveryStreamName=name,
                DeliveryStreamType="DirectPut",
                ExtendedS3DestinationConfiguration=destination,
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

    before = _settled(firehose, name)
    version = before["VersionId"]
    destination_id = before["Destinations"][0]["DestinationId"]
    assert _logging(before)["Enabled"] is False, (
        f"a stream created without CloudWatchLoggingOptions reports {_logging(before)!r}"
    )

    code, message = _refusal(lambda: firehose.update_destination(
        DeliveryStreamName=name,
        CurrentDeliveryStreamVersionId=version,
        DestinationId=destination_id,
        ExtendedS3DestinationUpdate={
            "CloudWatchLoggingOptions": {"Enabled": True, "LogGroupName": group}
        },
    ))
    assert (code, message) == ("InvalidArgumentException", _MISSING_STREAM_MESSAGE), (
        f"enabling CloudWatch logging without LogStreamName was refused with {code!r}: {message!r}"
    )
    after = _settled(firehose, name)
    assert after["VersionId"] == version and _logging(after)["Enabled"] is False, (
        f"the refused update left VersionId {after['VersionId']!r} (was {version!r}) and "
        f"logging {_logging(after)!r}; expected neither to change"
    )

    # Control: the same update naming the log stream is applied.
    logging = {"Enabled": True, "LogGroupName": group, "LogStreamName": _LOG_STREAM}
    firehose.update_destination(
        DeliveryStreamName=name,
        CurrentDeliveryStreamVersionId=version,
        DestinationId=destination_id,
        ExtendedS3DestinationUpdate={"CloudWatchLoggingOptions": logging},
    )
    want = str(int(version) + 1)
    deadline = time.monotonic() + 120
    updated = _settled(firehose, name)
    while updated["VersionId"] != want:
        assert time.monotonic() < deadline, (
            f"the accepted update left VersionId at {updated['VersionId']!r}, expected {want!r}"
        )
        time.sleep(2)
        updated = _settled(firehose, name)
    assert _logging(updated) == logging, (
        f"after the accepted update the stream reports {_logging(updated)!r}, expected {logging!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
