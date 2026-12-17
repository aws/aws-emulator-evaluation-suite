"""kinesis-source-configuration-without-role-arn-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-source-configuration-without-role-arn-rejected"
GROUP = "source-binding"
SERVICES = ["firehose"]


def _teardown(undo, *not_found):
    """A cleanup that runs ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {got!r}")


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-fhksrc-").lower()
    args = {"Bucket": name}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)

    def _drop():
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=name, Key=obj["Key"])
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(_drop, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _source_stream(ctx, kinesis) -> str:
    name = ctx.unique_name("sim2real-fhksrc-kds-")
    kinesis.create_stream(StreamName=name, ShardCount=1,
                          StreamModeDetails={"StreamMode": "PROVISIONED"})
    ctx.on_cleanup(_teardown(
        lambda: kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True),
        "ResourceNotFoundException"))
    deadline = time.monotonic() + _cap(ctx, 180.0)
    while True:
        summary = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"source stream stuck in {summary['StreamStatus']!r}")
        time.sleep(2.0)
    arn = summary["StreamARN"]
    assert re.fullmatch(
        rf"arn:[^:]+:kinesis:{re.escape(ctx.region)}:{ctx.account}:stream/{re.escape(name)}", arn
    ), f"source stream ARN has an unexpected form: {arn!r}"
    return arn


def _role(ctx, iam, bucket: str, stream_arn: str) -> str:
    name = ctx.unique_name("sim2real-fhksrc-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "firehose.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def _drop():
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_teardown(_drop, "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["kinesis:DescribeStream", "kinesis:DescribeStreamSummary",
                        "kinesis:GetShardIterator", "kinesis:GetRecords", "kinesis:ListShards"],
             "Resource": stream_arn},
            {"Effect": "Allow",
             "Action": ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket",
                        "s3:AbortMultipartUpload", "s3:ListBucketMultipartUploads"],
             "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="read-source-write-bucket",
                        PolicyDocument=json.dumps(access))
    return arn


def _create_retrying(fh, **kwargs):
    """CreateDeliveryStream, retried while the new role is not yet assumable by Firehose."""
    delay = 2.0
    for attempt in range(10):
        try:
            return fh.create_delivery_stream(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            retryable = err["Code"] == "InvalidArgumentException" and "assume" in err.get("Message", "")
            if not retryable or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _remove_stream(fh, name: str) -> None:
    fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    deadline = time.monotonic() + 45.0
    while time.monotonic() < deadline:
        try:
            fh.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2.0)
    raise AssertionError(f"Firehose stream still present 45 s after its delete: {name}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Kinesis-sourced stream needs both the stream ARN and the role ARN: a source block with no
    RoleARN is refused and creates nothing, while the full block yields a stream naming both.

    Reference: https://docs.aws.amazon.com/firehose/latest/APIReference/API_KinesisStreamSourceConfiguration.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    kinesis = ctx.client("kinesis")
    fh = ctx.client("firehose")
    # The SDK would refuse the omitted required member locally; the service must refuse it too.
    raw = ctx.client("firehose", config=Config(parameter_validation=False))

    bucket = _bucket(ctx, s3)
    stream_arn = _source_stream(ctx, kinesis)
    role_arn = _role(ctx, iam, bucket, stream_arn)
    destination = {"RoleARN": role_arn, "BucketARN": f"arn:aws:s3:::{bucket}"}

    refused = ctx.unique_name("sim2real-fhksrc-norole-")
    # Registered first: a target that wrongly accepts the request still has its stream removed.
    ctx.on_cleanup(_teardown(lambda: _remove_stream(fh, refused), "ResourceNotFoundException"))
    code, message = _refusal(lambda: raw.create_delivery_stream(
        DeliveryStreamName=refused,
        DeliveryStreamType="KinesisStreamAsSource",
        KinesisStreamSourceConfiguration={"KinesisStreamARN": stream_arn},
        ExtendedS3DestinationConfiguration=destination,
    ))
    expected = ("1 validation error detected: Value at "
                "'kinesisStreamSourceConfiguration.roleARN' failed to satisfy constraint: "
                "Member must not be null")
    assert (code, message) == ("ValidationException", expected), (
        f"a source block without RoleARN answered {(code, message)!r}"
    )
    absent = _refusal(lambda: fh.describe_delivery_stream(DeliveryStreamName=refused))
    assert absent == ("ResourceNotFoundException", f"Firehose under account {ctx.account} not found."), (
        f"the refused name answered {absent!r} to DescribeDeliveryStream"
    )

    control = ctx.unique_name("sim2real-fhksrc-ok-")
    _create_retrying(
        fh,
        DeliveryStreamName=control,
        DeliveryStreamType="KinesisStreamAsSource",
        KinesisStreamSourceConfiguration={"KinesisStreamARN": stream_arn, "RoleARN": role_arn},
        ExtendedS3DestinationConfiguration=destination,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _remove_stream(fh, control), "ResourceNotFoundException"))
    deadline = time.monotonic() + _cap(ctx, 240.0)
    while True:
        desc = fh.describe_delivery_stream(DeliveryStreamName=control)["DeliveryStreamDescription"]
        if desc["DeliveryStreamStatus"] == "ACTIVE":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"control stream stuck in {desc['DeliveryStreamStatus']!r}")
        time.sleep(2.0)
    assert desc["DeliveryStreamType"] == "KinesisStreamAsSource", (
        f"control stream type is {desc['DeliveryStreamType']!r}"
    )
    source = desc["Source"]["KinesisStreamSourceDescription"]
    assert (source["KinesisStreamARN"], source["RoleARN"]) == (stream_arn, role_arn), (
        "the control stream's source does not name the stream and role it was created with: "
        f"stream match {source['KinesisStreamARN'] == stream_arn}, role match {source['RoleARN'] == role_arn}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
