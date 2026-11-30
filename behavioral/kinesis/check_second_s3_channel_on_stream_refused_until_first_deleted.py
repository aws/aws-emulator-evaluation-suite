"""second-s3-channel-on-stream-refused-until-first-deleted."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "second-s3-channel-on-stream-refused-until-first-deleted"
GROUP = "negative-classes"
SERVICES = ["kinesis"]

_SECOND_DELIVERY_CODE = "LimitExceededException"
_LIMIT_PREFIX = (
    "This request exceeds the limit on the number of channels with destination type S3 that can "
    "be associated with stream "
)
_LIMIT_SUFFIX = ". Limit: 1."


def _try(call):
    """Returns ``(response, None)`` or ``(None, error)`` with the error's Code and Message."""
    try:
        return call(), None
    except ClientError as exc:
        return None, exc.response["Error"]


def _gone_ok(not_found: str, undo):
    def wrapped() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != not_found:
                raise

    return wrapped


def _clear_bucket(s3, bucket: str) -> None:
    try:
        objs = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    if objs:
        s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": o["Key"]} for o in objs]})
    s3.delete_bucket(Bucket=bucket)


def _read_status(kinesis, arn: str) -> str | None:
    try:
        return kinesis.describe_channel(ChannelARN=arn)["ChannelDescription"]["ChannelStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _settle(kinesis, arn: str, wait_s: float) -> dict:
    """DescribeChannel once the channel leaves CREATING/UPDATING, within ``wait_s``."""
    end = time.monotonic() + wait_s
    pause = 1.0
    while True:
        desc = kinesis.describe_channel(ChannelARN=arn)["ChannelDescription"]
        if desc["ChannelStatus"] not in ("CREATING", "UPDATING") or time.monotonic() > end:
            return desc
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _delete_and_confirm(kinesis, arn: str, wait_s: float = 240.0) -> None:
    """Delete a settled channel and poll until it no longer describes."""
    state = _read_status(kinesis, arn)
    if state in ("CREATING", "UPDATING"):
        state = _settle(kinesis, arn, wait_s)["ChannelStatus"]
    if state is None:
        return
    if state != "DELETING":
        _gone_ok("ResourceNotFoundException", lambda: kinesis.delete_channel(ChannelARN=arn))()
    end = time.monotonic() + wait_s
    pause = 1.0
    while _read_status(kinesis, arn) is not None:
        if time.monotonic() > end:
            raise AssertionError(f"channel {arn} still describes {wait_s}s after its delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _names_on(kinesis, stream_arn: str) -> list[str]:
    pages = kinesis.get_paginator("list_channels").paginate(StreamFilter=[{"StreamARN": stream_arn}])
    return sorted(c["ChannelName"] for page in pages for c in page["ChannelSummaries"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stream holds one delivery to general purpose S3: a second S3 channel is refused while the
    first exists and creates nothing, and is accepted once the first is deleted. The limit of one
    S3 delivery per stream is documented as fixed and not adjustable.

    Reference: https://docs.aws.amazon.com/streams/latest/dev/data-delivery-quotas.html
    """
    kinesis = ctx.client("kinesis")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    marker = {"sim2real": CHECK}

    stream = ctx.unique_name("sim2real-onedeliv-src-")
    kinesis.create_stream(StreamName=stream, StreamModeDetails={"StreamMode": "ON_DEMAND"}, Tags=marker)
    ctx.on_cleanup(
        _gone_ok(
            "ResourceNotFoundException",
            lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
        )
    )
    kinesis.get_waiter("stream_exists").wait(StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    stream_arn = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]["StreamARN"]

    bucket = ctx.unique_name("sim2real-onedeliv-dst-").lower()
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _clear_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    bucket_arn = f"arn:aws:s3:::{bucket}"

    role = ctx.unique_name("sim2real-onedeliv-role-")
    trust = {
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
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok("NoSuchEntity", lambda: iam.delete_role(RoleName=role)))
    permissions = {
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
                "Resource": [stream_arn, f"{stream_arn}/*"],
            },
            {
                "Effect": "Allow",
                "Action": ["s3:PutObject", "s3:GetObject", "s3:ListBucket", "s3:GetBucketLocation",
                           "s3:AbortMultipartUpload"],
                "Resource": [bucket_arn, f"{bucket_arn}/*"],
            },
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="channel-access", PolicyDocument=json.dumps(permissions))
    ctx.on_cleanup(
        _gone_ok("NoSuchEntity", lambda: iam.delete_role_policy(RoleName=role, PolicyName="channel-access"))
    )

    def open_channel(name: str, prefix: str):
        return kinesis.create_channel(
            ChannelName=name,
            ServiceExecutionRoleARN=role_arn,
            StreamConfigurationList=[{"StreamARN": stream_arn, "RecordConfiguration": {"RecordFormatType": "STRING"}}],
            S3DestinationConfiguration={
                "DataFreshnessInSeconds": 300,
                "StorageConfiguration": {
                    "BucketARN": bucket_arn,
                    "ExpectedBucketOwner": ctx.account,
                    "CompressionType": "NONE",
                    "OutputKeyTemplate": f"{prefix}/",
                },
            },
            Tags=marker,
        )

    first = ctx.unique_name("sim2real-onedeliv-first-")
    made = None
    for attempt in range(8):
        # The service cannot assume a just-created role until IAM has propagated it.
        made, err = _try(lambda: open_channel(first, "first"))
        if made is not None or not err.get("Message", "").startswith("Unable to assume"):
            break
        time.sleep(min(5 * 2**attempt, 30))
    assert made is not None, f"the first S3 channel was refused: {err!r}"
    first_arn = made["ChannelDescription"]["ChannelARN"]
    ctx.on_cleanup(lambda: _delete_and_confirm(kinesis, first_arn))
    first_desc = _settle(kinesis, first_arn, 300)
    assert first_desc["ChannelStatus"] == "ACTIVE", (
        f"first channel is {first_desc['ChannelStatus']!r}: {first_desc.get('ChannelStatusReason')!r}"
    )

    second = ctx.unique_name("sim2real-onedeliv-second-")
    extra, err = _try(lambda: open_channel(second, "second"))
    if extra is not None:
        ctx.on_cleanup(lambda a=extra["ChannelDescription"]["ChannelARN"]: _delete_and_confirm(kinesis, a))
        raise AssertionError(f"a second S3 channel on the stream was accepted: {extra['ChannelDescription']!r}")
    assert err["Code"] == _SECOND_DELIVERY_CODE, f"second channel refused with {err!r}"
    message = err.get("Message", "")
    assert message.startswith(_LIMIT_PREFIX) and message.endswith(_LIMIT_SUFFIX), (
        f"second channel refused with message {message!r}"
    )
    assert stream_arn in message[len(_LIMIT_PREFIX):], f"the refusal does not name the stream: {message!r}"
    assert _names_on(kinesis, stream_arn) == [first], (
        f"while refused, the stream lists {_names_on(kinesis, stream_arn)!r}; expected the first alone"
    )

    _delete_and_confirm(kinesis, first_arn)

    extra, err = _try(lambda: open_channel(second, "second"))
    assert extra is not None, f"with the first channel gone, the second was still refused: {err!r}"
    second_arn = extra["ChannelDescription"]["ChannelARN"]
    ctx.on_cleanup(lambda: _delete_and_confirm(kinesis, second_arn))
    second_desc = _settle(kinesis, second_arn, 300)
    assert second_desc["ChannelStatus"] == "ACTIVE", (
        f"second channel is {second_desc['ChannelStatus']!r}: {second_desc.get('ChannelStatusReason')!r}"
    )
    assert _names_on(kinesis, stream_arn) == [second], (
        f"after the swap the stream lists {_names_on(kinesis, stream_arn)!r}; expected the second alone"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
