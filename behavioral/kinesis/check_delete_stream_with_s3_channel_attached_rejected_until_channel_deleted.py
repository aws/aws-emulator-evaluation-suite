"""delete-stream-with-s3-channel-attached-rejected-until-channel-deleted."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-stream-with-s3-channel-attached-rejected-until-channel-deleted"
GROUP = "data-delivery"
SERVICES = ["kinesis"]

_FRESHNESS_S = 300
_IN_USE_HEAD = "Stream "
_IN_USE_TAIL = (
    " cannot be deleted because it is associated with one or more channels. Delete all"
    " associated channels before deleting the stream."
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success is a failure."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _budget_s(ctx, want: float, reserve: float = 90.0) -> float:
    """``want`` seconds, cut to what the runner leaves the check less a teardown reserve."""
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - reserve))


def _stream_status(kinesis, name: str, want: str, budget: float) -> dict:
    deadline = time.monotonic() + budget
    while True:
        summary = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == want:
            return summary
        if time.monotonic() > deadline:
            raise AssertionError(f"stream stayed {summary['StreamStatus']!r}, never {want!r}")
        time.sleep(2)


def _stream_gone(kinesis, name: str, budget: float) -> None:
    deadline = time.monotonic() + budget
    while True:
        try:
            status = kinesis.describe_stream_summary(StreamName=name)[
                "StreamDescriptionSummary"]["StreamStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"deleted stream still reads {status!r}")
        time.sleep(2)


def _delete_stream(kinesis, name: str) -> None:
    kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    _stream_gone(kinesis, name, 120)


def _channel_active(kinesis, arn: str, budget: float) -> dict:
    deadline = time.monotonic() + budget
    while True:
        desc = kinesis.describe_channel(ChannelARN=arn)["ChannelDescription"]
        if desc["ChannelStatus"] == "ACTIVE":
            return desc
        if desc["ChannelStatus"] == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(
                f"channel reached {desc['ChannelStatus']!r}, not ACTIVE: "
                f"{desc.get('ChannelStatusReason')!r}"
            )
        time.sleep(2)


def _channel_gone(kinesis, arn: str, budget: float) -> None:
    deadline = time.monotonic() + budget
    while True:
        try:
            status = kinesis.describe_channel(ChannelARN=arn)["ChannelDescription"]["ChannelStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"deleted channel still reads {status!r}")
        time.sleep(2)


def _delete_channel(kinesis, arn: str) -> None:
    kinesis.delete_channel(ChannelARN=arn)
    _channel_gone(kinesis, arn, 120)


def _assert_in_use(got: tuple[str, str], what: str) -> None:
    """The channel-attached refusal: its code exactly, its message by the fixed text around the
    stream and account it names."""
    code, message = got
    assert code == "ResourceInUseException", f"{what} answered code {code!r}, not ResourceInUseException"
    assert message.startswith(_IN_USE_HEAD) and message.endswith(_IN_USE_TAIL), (
        f"{what} answered message {message!r}, not the channel-attached refusal"
    )


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _create_channel(kinesis, **kwargs) -> str:
    """CreateChannel, retried while the new role is still propagating to the service."""
    delay = 2.0
    for attempt in range(10):
        try:
            return kinesis.create_channel(**kwargs)["ChannelDescription"]["ChannelARN"]
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if not msg.startswith("Unable to assume the service execution role") or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 15.0)
    raise AssertionError("unreachable")


def _channels_of(kinesis, stream_arn: str) -> list[str]:
    """Every channel ARN ListChannels names for the stream, across pages."""
    arns, kwargs = [], {"StreamFilter": [{"StreamARN": stream_arn}]}
    while True:
        page = kinesis.list_channels(**kwargs)
        arns += [c["ChannelARN"] for c in page["ChannelSummaries"]]
        if not page.get("NextToken"):
            return arns
        kwargs = {"NextToken": page["NextToken"]}


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """DeleteStream is refused with ResourceInUseException while an S3 delivery channel is
    attached, EnforceConsumerDeletion or not; the stream keeps serving writes, and the same
    delete succeeds once the channel is deleted.

    Reference: https://docs.aws.amazon.com/streams/latest/dev/data-delivery-troubleshooting.html
    Reference: https://docs.aws.amazon.com/streams/latest/dev/data-delivery-s3-delete.html
    """
    kinesis = ctx.client("kinesis")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    tag = {"Key": "sim2real", "Value": CHECK}

    bucket = ctx.unique_name("sim2real-kin-chdel-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [tag]})
    bucket_arn = f"arn:aws:s3:::{bucket}"

    stream = ctx.unique_name("sim2real-kin-chdel-")
    kinesis.create_stream(StreamName=stream, StreamModeDetails={"StreamMode": "ON_DEMAND"},
                          Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: _delete_stream(kinesis, stream), "ResourceNotFoundException"))
    stream_arn = _stream_status(kinesis, stream, "ACTIVE", 180)["StreamARN"]
    arn_head = rf"arn:aws[a-z-]*:kinesis:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
    assert re.fullmatch(rf"{arn_head}:stream/{re.escape(stream)}", stream_arn), (
        f"the stream summary names ARN {stream_arn!r}, not the stream ARN form for its name"
    )

    role = ctx.unique_name("sim2real-kin-chdel-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "kinesis.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[tag])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:ListBucketMultipartUploads",
                                       "s3:GetBucketLocation"],
         "Resource": [bucket_arn, f"{bucket_arn}/*"]},
        {"Effect": "Allow", "Resource": [f"{bucket_arn}/*"], "Action": [
            "s3:PutObject", "s3:GetObject", "s3:AbortMultipartUpload", "s3:CreateMultipartUpload", "s3:UploadPart",
            "s3:CompleteMultipartUpload", "s3:ListMultipartUploads", "s3:ListMultipartUploadParts"]},
        {"Effect": "Allow", "Resource": [stream_arn, f"{stream_arn}/*"], "Action": [
            "kinesis:DescribeStream", "kinesis:DescribeStreamSummary", "kinesis:ListShards",
            "kinesis:GetShardIterator", "kinesis:GetRecords", "kinesis:SubscribeToShard",
            "kinesis:RegisterStreamConsumer", "kinesis:DescribeStreamConsumer",
            "kinesis:DeregisterStreamConsumer"]},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="delivery", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="delivery"),
                             "NoSuchEntity"))

    channel_name = ctx.unique_name("sim2real-kin-chdel-")
    channel_arn = _create_channel(
        kinesis,
        ChannelName=channel_name,
        ServiceExecutionRoleARN=role_arn,
        StreamConfigurationList=[
            {"StreamARN": stream_arn, "RecordConfiguration": {"RecordFormatType": "JSON"}}],
        S3DestinationConfiguration={
            "StorageConfiguration": {"BucketARN": bucket_arn, "ExpectedBucketOwner": ctx.account,
                                     "CompressionType": "NONE"},
            "DataFreshnessInSeconds": _FRESHNESS_S,
        },
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: _delete_channel(kinesis, channel_arn),
                             "ResourceNotFoundException"))
    # A channel ARN ends in an id the service generates, not in the channel's name.
    assert re.fullmatch(rf"{arn_head}:channel/[a-z0-9]+", channel_arn), (
        f"CreateChannel returned ARN {channel_arn!r}, not the channel ARN form"
    )
    _channel_active(kinesis, channel_arn, _budget_s(ctx, 600))

    _assert_in_use(_refusal(lambda: kinesis.delete_stream(StreamName=stream)),
                   "DeleteStream with a channel attached")

    # The refused delete left the stream writable: the record written now reads back.
    body = json.dumps({"probe": ctx.unique_name("after-refusal-")}).encode()
    put = kinesis.put_record(StreamName=stream, PartitionKey="p", Data=body)
    assert re.fullmatch(r"\d+", put["SequenceNumber"]), (
        f"PutRecord after the refused delete returned sequence number {put['SequenceNumber']!r}"
    )
    iterator = kinesis.get_shard_iterator(
        StreamName=stream, ShardId=put["ShardId"], ShardIteratorType="AT_SEQUENCE_NUMBER",
        StartingSequenceNumber=put["SequenceNumber"])["ShardIterator"]
    deadline = time.monotonic() + _budget_s(ctx, 30)
    while True:
        page = kinesis.get_records(ShardIterator=iterator, Limit=1)
        read = page["Records"]
        if read or time.monotonic() > deadline:
            break
        iterator = page["NextShardIterator"]
        time.sleep(1)
    assert [(r["SequenceNumber"], r["Data"]) for r in read] == [(put["SequenceNumber"], body)], (
        f"GetRecords at the written sequence number read {len(read)} record(s), not the one written"
    )

    _assert_in_use(
        _refusal(lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True)),
        "DeleteStream with EnforceConsumerDeletion")

    # The refused deletes left the stream and its channel as they were.
    status = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]["StreamStatus"]
    assert status == "ACTIVE", f"after the refused deletes the stream reads {status!r}, not ACTIVE"
    listed = _channels_of(kinesis, stream_arn)
    assert listed == [channel_arn], f"ListChannels for the stream lists {len(listed)} channel(s), expected ours alone"

    kinesis.delete_channel(ChannelARN=channel_arn)
    _channel_gone(kinesis, channel_arn, _budget_s(ctx, 300))
    deadline = time.monotonic() + _budget_s(ctx, 120)
    while (left := _channels_of(kinesis, stream_arn)) and time.monotonic() < deadline:
        time.sleep(2)
    assert left == [], f"ListChannels still lists {len(left)} channel(s) for the stream after the delete"

    kinesis.delete_stream(StreamName=stream)
    _stream_gone(kinesis, stream, _budget_s(ctx, 180))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
