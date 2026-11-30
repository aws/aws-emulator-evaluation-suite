"""s3-channel-refuses-second-source-stream."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-channel-refuses-second-source-stream"
GROUP = "negative-classes"
SERVICES = ["kinesis"]

_TWO_STREAMS_CODE = "ValidationException"
_TWO_STREAMS_MESSAGE = "StreamConfigurationList should contain exactly 1 stream."


def _outcome(call) -> tuple[str, str, dict | None]:
    """(code, message, None) for a refused call, ("", "", response) for an accepted one."""
    try:
        return "", "", call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""), None


def _ignoring(codes: tuple[str, ...], undo):
    """A teardown that treats only the resource's own not-found codes as already gone."""

    def teardown() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return teardown


def _purge_bucket(s3, bucket: str) -> None:
    try:
        contents = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    if contents:
        s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": c["Key"]} for c in contents]})
    s3.delete_bucket(Bucket=bucket)


def _status(kinesis, arn: str) -> str | None:
    try:
        return kinesis.describe_channel(ChannelARN=arn)["ChannelDescription"]["ChannelStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _drop_channel(kinesis, arn: str) -> None:
    """Wait out CREATING/UPDATING, delete, then poll until DescribeChannel reports it gone."""
    pause = 1.0
    for _ in range(12):
        if _status(kinesis, arn) not in ("CREATING", "UPDATING"):
            break
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    if _status(kinesis, arn) not in (None, "DELETING"):
        _ignoring(("ResourceNotFoundException",), lambda: kinesis.delete_channel(ChannelARN=arn))()
    limit = time.monotonic() + 240
    pause = 1.0
    while _status(kinesis, arn) is not None:
        if time.monotonic() > limit:
            raise AssertionError(f"channel {arn} still present 240s after its delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _make_stream(ctx, kinesis, name: str, tag: dict) -> str:
    kinesis.create_stream(StreamName=name, StreamModeDetails={"StreamMode": "ON_DEMAND"}, Tags=tag)
    ctx.on_cleanup(
        _ignoring(
            ("ResourceNotFoundException",),
            lambda: kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True),
        )
    )
    return name


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An S3 delivery channel reads exactly one stream: listing two source streams is refused and
    creates nothing, while the same request with the first stream alone goes ACTIVE.

    Reference: https://docs.aws.amazon.com/streams/latest/dev/data-delivery-quotas.html
    """
    kinesis = ctx.client("kinesis")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    tag = {"sim2real": CHECK}

    stream_a = _make_stream(ctx, kinesis, ctx.unique_name("sim2real-twosrc-a-"), tag)
    stream_b = _make_stream(ctx, kinesis, ctx.unique_name("sim2real-twosrc-b-"), tag)
    waiter = kinesis.get_waiter("stream_exists")
    arns = []
    for name in (stream_a, stream_b):
        waiter.wait(StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
        arns.append(kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamARN"])
    arn_a, arn_b = arns

    bucket = ctx.unique_name("sim2real-twosrc-out-").lower()
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _purge_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    bucket_arn = f"arn:aws:s3:::{bucket}"

    role = ctx.unique_name("sim2real-twosrc-role-")
    assume = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "kinesis.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(assume),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignoring(("NoSuchEntity",), lambda: iam.delete_role(RoleName=role)))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "kinesis:DescribeStreamSummary",
                    "kinesis:ListShards",
                    "kinesis:GetShardIterator",
                    "kinesis:GetRecords",
                    "kinesis:RegisterStreamConsumer",
                    "kinesis:DescribeStreamConsumer",
                    "kinesis:DeregisterStreamConsumer",
                    "kinesis:SubscribeToShard",
                ],
                "Resource": [arn_a, f"{arn_a}/*", arn_b, f"{arn_b}/*"],
            },
            {
                "Effect": "Allow",
                "Action": ["s3:PutObject", "s3:GetObject", "s3:ListBucket", "s3:GetBucketLocation",
                           "s3:AbortMultipartUpload"],
                "Resource": [bucket_arn, f"{bucket_arn}/*"],
            },
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="read-and-write", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _ignoring(("NoSuchEntity",), lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-and-write"))
    )

    channel = ctx.unique_name("sim2real-twosrc-ch-")

    def request(sources: list[str]):
        return kinesis.create_channel(
            ChannelName=channel,
            ServiceExecutionRoleARN=role_arn,
            StreamConfigurationList=[
                {"StreamARN": a, "RecordConfiguration": {"RecordFormatType": "JSON"}} for a in sources
            ],
            S3DestinationConfiguration={
                "DataFreshnessInSeconds": 300,
                "StorageConfiguration": {
                    "BucketARN": bucket_arn,
                    "ExpectedBucketOwner": ctx.account,
                    "CompressionType": "NONE",
                },
            },
            Tags=tag,
        )

    def once_assumable(sources: list[str]):
        # The service is refused the new role until IAM has propagated it.
        for attempt in range(8):
            code, message, made = _outcome(lambda: request(sources))
            if made is not None or not message.startswith("Unable to assume"):
                return code, message, made
            time.sleep(min(5 * 2**attempt, 30))
        return code, message, made

    code, message, made = once_assumable([arn_a, arn_b])
    if made is not None:
        ctx.on_cleanup(lambda a=made["ChannelDescription"]["ChannelARN"]: _drop_channel(kinesis, a))
        raise AssertionError(f"a channel over two streams was created: {made['ChannelDescription']!r}")
    assert code == _TWO_STREAMS_CODE, f"two-stream channel refused with {code!r}: {message!r}"
    assert message == _TWO_STREAMS_MESSAGE, f"two-stream channel refused with message {message!r}"

    for arn in (arn_a, arn_b):
        pages = kinesis.get_paginator("list_channels").paginate(StreamFilter=[{"StreamARN": arn}])
        left = [s["ChannelName"] for p in pages for s in p["ChannelSummaries"]]
        assert left == [], f"after the refusal, ListChannels for a source stream returned {left!r}"

    code, message, made = once_assumable([arn_a])
    assert made is not None, f"the one-stream request was refused: {code!r} {message!r}"
    channel_arn = made["ChannelDescription"]["ChannelARN"]
    ctx.on_cleanup(lambda: _drop_channel(kinesis, channel_arn))

    limit = time.monotonic() + 300
    pause = 1.0
    while True:
        desc = kinesis.describe_channel(ChannelARN=channel_arn)["ChannelDescription"]
        if desc["ChannelStatus"] in ("ACTIVE", "FAILED") or time.monotonic() > limit:
            break
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    assert desc["ChannelStatus"] == "ACTIVE", (
        f"one-stream channel is {desc['ChannelStatus']!r}: {desc.get('ChannelStatusReason')!r}"
    )
    read_from = [s["StreamARN"] for s in desc["StreamConfigurationList"]]
    assert read_from == [arn_a], f"channel reads {len(read_from)} stream(s), expected only the first"

    pages = kinesis.get_paginator("list_channels").paginate(StreamFilter=[{"StreamARN": arn_b}])
    on_b = [s["ChannelName"] for p in pages for s in p["ChannelSummaries"]]
    assert on_b == [], f"the stream left out of the request lists channels {on_b!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
