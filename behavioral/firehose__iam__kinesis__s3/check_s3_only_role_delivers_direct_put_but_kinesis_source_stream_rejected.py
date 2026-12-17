"""s3-only-role-delivers-direct-put-but-kinesis-source-stream-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-only-role-delivers-direct-put-but-kinesis-source-stream-rejected"
GROUP = "delivery-role-scope"
SERVICES = ["firehose", "iam", "kinesis", "s3"]

_TAG = "s3-only-delivery-role"
_S3_ACTIONS = [
    "s3:AbortMultipartUpload",
    "s3:GetBucketLocation",
    "s3:GetObject",
    "s3:ListBucket",
    "s3:ListBucketMultipartUploads",
    "s3:PutObject",
]
_KINESIS_ACTIONS = [
    "kinesis:DescribeStream",
    "kinesis:GetShardIterator",
    "kinesis:GetRecords",
    "kinesis:ListShards",
]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, done, *, budget_s: float, what: str, pause_s: float = 2.0):
    """Poll ``read()`` until ``done(value)``; raise naming the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause_s)


def _refusal(fn) -> tuple[str, str]:
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
    for page in pages:
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _delete_stream_and_wait(fh, name: str, budget_s: float = 45.0) -> None:
    """Delete the stream and wait until it is gone, so its role outlives it."""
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


def _create_stream(ctx, fh, name: str, role_arn: str, *, refused_ok: set[str], **source):
    """CreateDeliveryStream, retrying only while IAM propagates the new role or policy.

    Returns ``None`` on success, or the (code, message) of a refusal not in ``refused_ok``.
    """
    unassumable = f"Firehose is unable to assume role {role_arn}. Please check the role provided."
    retry_messages = {unassumable} | refused_ok
    last = None
    for attempt in range(10):
        try:
            fh.create_delivery_stream(
                DeliveryStreamName=name,
                Tags=[{"Key": "sim2real", "Value": _TAG}],
                **source,
            )
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            msg = exc.response["Error"].get("Message", "")
            if code == "InvalidArgumentException" and msg in retry_messages:
                last = (code, msg)
                time.sleep(min(2.0 * 1.6**attempt, 15.0))
                continue
            return code, msg
        ctx.on_cleanup(lambda n=name: _delete_stream_and_wait(fh, n))
        return None
    return last


def _stream_status(fh, name: str) -> str:
    return fh.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"][
        "DeliveryStreamStatus"
    ]


def _bodies(s3, bucket: str) -> list[bytes]:
    out = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            out.append(s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read())
    return out


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A delivery role holding only the S3 statement delivers a Direct PUT stream's records, while
    a Kinesis-sourced stream with that role is refused with InvalidArgumentException naming
    kinesis:DescribeStream, and is created once the Kinesis read statement is added.

    Reference: https://docs.aws.amazon.com/firehose/latest/dev/controlling-access.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    kinesis = ctx.client("kinesis")
    fh = ctx.client("firehose")

    bucket = ctx.unique_name("sim2real-xsvc-fhrole-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": _TAG}]})

    stream_name = ctx.unique_name("sim2real-xsvc-fhsrc-")
    kinesis.create_stream(StreamName=stream_name, ShardCount=1)
    ctx.on_cleanup(
        _teardown(
            lambda: kinesis.delete_stream(StreamName=stream_name, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    kinesis.add_tags_to_stream(StreamName=stream_name, Tags={"sim2real": _TAG})
    stream_arn = kinesis.describe_stream_summary(StreamName=stream_name)[
        "StreamDescriptionSummary"
    ]["StreamARN"]
    partition = stream_arn.split(":")[1]
    bucket_arn = f"arn:{partition}:s3:::{bucket}"

    role_name = ctx.unique_name("sim2real-xsvc-fhrole-")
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
    s3_statement = {
        "Effect": "Allow",
        "Action": _S3_ACTIONS,
        "Resource": [bucket_arn, f"{bucket_arn}/*"],
    }
    policy_name = "delivery"
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName=policy_name,
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [s3_statement]}),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=policy_name),
            "NoSuchEntity",
        )
    )

    destination = {
        "RoleARN": role_arn,
        "BucketARN": bucket_arn,
        "BufferingHints": {"SizeInMBs": 1, "IntervalInSeconds": 0},
    }

    # Direct PUT with the S3-only role: accepted and delivering.
    direct_name = ctx.unique_name("sim2real-xsvc-fhdp-")
    direct = _create_stream(
        ctx,
        fh,
        direct_name,
        role_arn,
        refused_ok=set(),
        DeliveryStreamType="DirectPut",
        ExtendedS3DestinationConfiguration={**destination, "Prefix": "direct/"},
    )
    assert direct is None, f"Direct PUT stream with the S3-only role was refused: {direct!r}"
    status = _until(
        lambda: _stream_status(fh, direct_name),
        lambda s: s in ("ACTIVE", "CREATING_FAILED"),
        budget_s=240,
        what="Direct PUT stream did not become ACTIVE",
    )
    assert status == "ACTIVE", f"Direct PUT stream ended {status!r}, expected ACTIVE"

    marker = ctx.unique_name("direct-put-")
    fh.put_record(DeliveryStreamName=direct_name, Record={"Data": f"{marker}\n".encode()})
    bodies = _until(
        lambda: _bodies(s3, bucket),
        lambda b: any(marker.encode() in x for x in b),
        budget_s=240,
        what="the Direct PUT record never reached the bucket",
        pause_s=2.0,
    )
    delivered = b"".join(bodies)
    assert delivered.count(marker.encode()) >= 1, (
        f"bucket holds {len(bodies)} object(s) without the record {marker!r}"
    )

    # Kinesis as the source with the same role: refused, naming the missing read action.
    kin_name = ctx.unique_name("sim2real-xsvc-fhks-")
    source = {
        "DeliveryStreamType": "KinesisStreamAsSource",
        "KinesisStreamSourceConfiguration": {"KinesisStreamARN": stream_arn, "RoleARN": role_arn},
        "ExtendedS3DestinationConfiguration": {**destination, "Prefix": "kinesis/"},
    }
    want = (
        f"Role {role_arn} is not authorized to perform: kinesis:DescribeStream "
        f"on resource {stream_arn}."
    )
    refused = _create_stream(ctx, fh, kin_name, role_arn, refused_ok=set(), **source)
    assert refused == ("InvalidArgumentException", want), (
        f"Kinesis-sourced create with the S3-only role answered {refused!r}, "
        f"expected InvalidArgumentException {want!r}"
    )
    absent = _refusal(lambda: fh.describe_delivery_stream(DeliveryStreamName=kin_name))
    want_absent = ("ResourceNotFoundException", f"Firehose under account {ctx.account} not found.")
    assert absent == want_absent, f"refused stream should not exist; describe gave {absent!r}"

    # Add the Kinesis read statement: the identical create now succeeds.
    kinesis_statement = {"Effect": "Allow", "Action": _KINESIS_ACTIONS, "Resource": stream_arn}
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName=policy_name,
        PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": [s3_statement, kinesis_statement]}
        ),
    )
    restored = _create_stream(ctx, fh, kin_name, role_arn, refused_ok={want}, **source)
    assert restored is None, f"Kinesis-sourced create still refused after the grant: {restored!r}"
    status = _until(
        lambda: _stream_status(fh, kin_name),
        lambda s: s in ("ACTIVE", "CREATING_FAILED"),
        budget_s=240,
        what="Kinesis-sourced stream did not become ACTIVE",
    )
    assert status == "ACTIVE", f"Kinesis-sourced stream ended {status!r}, expected ACTIVE"
    described = fh.describe_delivery_stream(DeliveryStreamName=kin_name)["DeliveryStreamDescription"]
    source_arn = described["Source"]["KinesisStreamSourceDescription"]["KinesisStreamARN"]
    assert source_arn == stream_arn, f"stream source is {source_arn!r}, expected the created stream"

    # Both streams are deleted here, before the role, so neither delete outlives the cleanup.
    for name in (kin_name, direct_name):
        _delete_stream_and_wait(fh, name, budget_s=240.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
