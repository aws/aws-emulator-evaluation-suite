"""create-channel-expected-bucket-owner-outside-twelve-characters-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-channel-expected-bucket-owner-outside-twelve-characters-rejected"
GROUP = "validation"
SERVICES = ["iam", "kinesis", "s3"]

#: ExpectedBucketOwner is an account id: exactly 12 characters.
_OWNER_LEN = 12
_OWNER_SHORT = "1" * (_OWNER_LEN - 1)
_OWNER_LONG = "1" * (_OWNER_LEN + 1)
_OWNER_FIELD = "s3DestinationConfiguration.storageConfiguration.expectedBucketOwner"


_HEAD = "2 validation errors detected: "


def _length_refusal(bound: str) -> tuple[str, str]:
    """A wrong-length owner also breaks the \\d{12} pattern; the message names both, not the value."""
    prefix = f"Value at '{_OWNER_FIELD}' failed to satisfy constraint: Member must"
    return (
        "ValidationException",
        f"{_HEAD}{prefix} have length {bound}; "
        f"{prefix} satisfy regular expression pattern: \\d{{{_OWNER_LEN}}}",
    )


def _in_clause_order(message: str) -> str:
    """The message with its '; '-separated violations sorted: AWS lists them in no fixed order."""
    if not message.startswith(_HEAD):
        return message
    return _HEAD + "; ".join(sorted(message[len(_HEAD):].split("; ")))


def _drop(undo, *gone_codes: str):
    """Cleanup calling ``undo``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _wait_stream_active(kinesis, name: str, budget_s: float = 180.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        summary = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE":
            return summary
        if time.monotonic() > deadline:
            raise AssertionError(f"stream stayed {summary['StreamStatus']!r} for {budget_s}s")
        time.sleep(2)


def _channel_state(kinesis, arn: str) -> dict | None:
    try:
        return kinesis.describe_channel(ChannelARN=arn)["ChannelDescription"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _wait_channel_settled(kinesis, arn: str, budget_s: float = 300.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        desc = _channel_state(kinesis, arn)
        assert desc is not None, "DescribeChannel lost the channel CreateChannel just accepted"
        if desc["ChannelStatus"] in ("ACTIVE", "FAILED"):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"channel stayed {desc['ChannelStatus']!r} for {budget_s}s")
        time.sleep(2)


def _remove_channel(kinesis, arn: str, budget_s: float = 300.0) -> None:
    """Delete the channel once it leaves CREATING/UPDATING, then wait until it is not found."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    for _ in range(10):
        desc = _channel_state(kinesis, arn)
        if desc is None:
            return
        if desc["ChannelStatus"] == "DELETING":
            break
        if desc["ChannelStatus"] in ("ACTIVE", "FAILED"):
            try:
                kinesis.delete_channel(ChannelARN=arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            break
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    while _channel_state(kinesis, arn) is not None:
        if time.monotonic() > deadline:
            raise AssertionError(f"channel still describable {budget_s}s after DeleteChannel")
        time.sleep(2)


def _refusal(kinesis, request: dict, on_accept) -> tuple[str, str]:
    """(code, clause-ordered message) of a refused CreateChannel; an accepted one is torn down and fails."""
    try:
        resp = kinesis.create_channel(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], _in_clause_order(exc.response["Error"].get("Message", ""))
    on_accept(resp["ChannelDescription"]["ChannelARN"])
    raise AssertionError(
        f"CreateChannel accepted ExpectedBucketOwner "
        f"{request['S3DestinationConfiguration']['StorageConfiguration']['ExpectedBucketOwner']!r}"
    )


def _create_accepted(kinesis, request: dict) -> dict:
    """CreateChannel, retried only while the new execution role is not yet assumable."""
    delay = 2.0
    for attempt in range(10):
        try:
            return kinesis.create_channel(**request)["ChannelDescription"]
        except ClientError as exc:
            err = exc.response["Error"]
            role_not_ready = err["Code"] in ("AccessDeniedException", "InvalidArgumentException") or (
                err["Code"] == "ValidationException" and "service execution role" in err.get("Message", "")
            )
            if not role_not_ready or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)
    raise AssertionError("CreateChannel was never attempted")


def _channels_on(kinesis, stream_arn: str) -> set:
    found = set()
    for page in kinesis.get_paginator("list_channels").paginate(StreamFilter=[{"StreamARN": stream_arn}]):
        found.update(c["ChannelName"] for c in page["ChannelSummaries"])
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateChannel accepts an S3 ExpectedBucketOwner of exactly 12 characters (the bucket's own
    account) and refuses 11 or 13 with a length validation error, creating no channel for either.

    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_S3StorageConfiguration.html
    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_CreateChannel.html
    """
    kinesis = ctx.client("kinesis")
    unchecked = ctx.client("kinesis", config=Config(parameter_validation=False))
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    stream = ctx.unique_name("sim2real-behav-kinebo-")
    kinesis.create_stream(
        StreamName=stream,
        StreamModeDetails={"StreamMode": "ON_DEMAND"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        _drop(
            lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    stream_arn = _wait_stream_active(kinesis, stream)["StreamARN"]

    bucket = ctx.unique_name("sim2real-behav-kinebo-").lower()
    create_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_drop(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    bucket_arn = f"arn:aws:s3:::{bucket}"

    role = ctx.unique_name("sim2real-behav-kinebo-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "kinesis.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_drop(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grants = {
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
                "Action": [
                    "s3:PutObject",
                    "s3:GetObject",
                    "s3:ListBucket",
                    "s3:GetBucketLocation",
                    "s3:AbortMultipartUpload",
                ],
                "Resource": [bucket_arn, f"{bucket_arn}/*"],
            },
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="delivery", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(
        _drop(lambda: iam.delete_role_policy(RoleName=role, PolicyName="delivery"), "NoSuchEntity")
    )

    def request(name: str, owner: str) -> dict:
        return {
            "ChannelName": name,
            "ServiceExecutionRoleARN": role_arn,
            "StreamConfigurationList": [
                {"StreamARN": stream_arn, "RecordConfiguration": {"RecordFormatType": "JSON"}}
            ],
            "S3DestinationConfiguration": {
                "StorageConfiguration": {
                    "BucketARN": bucket_arn,
                    "CompressionType": "NONE",
                    "ExpectedBucketOwner": owner,
                }
            },
            "Tags": {"sim2real": CHECK},
        }

    def drop_channel(arn: str) -> None:
        ctx.on_cleanup(lambda a=arn: _remove_channel(kinesis, a))

    good = ctx.unique_name("sim2real-behav-kinebo-ok-")
    created = _create_accepted(kinesis, request(good, ctx.account))
    drop_channel(created["ChannelARN"])
    settled = _wait_channel_settled(kinesis, created["ChannelARN"])
    assert settled["ChannelStatus"] == "ACTIVE", (
        f"a channel whose ExpectedBucketOwner is the bucket's own account reads "
        f"{settled['ChannelStatus']!r}, expected 'ACTIVE'"
    )
    owner = settled["S3DestinationConfiguration"]["StorageConfiguration"]["ExpectedBucketOwner"]
    assert owner == ctx.account and len(owner) == _OWNER_LEN, (
        f"DescribeChannel reports ExpectedBucketOwner of length {len(owner)}, expected the "
        f"{_OWNER_LEN}-character account id the request named"
    )

    short_name = ctx.unique_name("sim2real-behav-kinebo-short-")
    got = _refusal(unchecked, request(short_name, _OWNER_SHORT), drop_channel)
    want = _length_refusal(f"greater than or equal to {_OWNER_LEN}")
    assert got == want, f"an {_OWNER_LEN - 1}-character ExpectedBucketOwner: expected {want!r}, got {got!r}"

    long_name = ctx.unique_name("sim2real-behav-kinebo-long-")
    got = _refusal(kinesis, request(long_name, _OWNER_LONG), drop_channel)
    want = _length_refusal(f"less than or equal to {_OWNER_LEN}")
    assert got == want, f"a {_OWNER_LEN + 1}-character ExpectedBucketOwner: expected {want!r}, got {got!r}"

    listed = _channels_on(kinesis, stream_arn)
    assert listed == {good}, (
        f"ListChannels on the stream lists {sorted(listed)!r}; only {good!r} was accepted"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
