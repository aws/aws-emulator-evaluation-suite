"""create-channel-role-not-trusting-kinesis-rejected-until-trust-fixed."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-channel-role-not-trusting-kinesis-rejected-until-trust-fixed"
GROUP = "data-delivery"
SERVICES = ["iam", "kinesis"]

_UNASSUMABLE = (
    "Unable to assume the service execution role. Verify that the role exists and the trust "
    "policy allows Kinesis service principal and sts:AssumeRole permissions."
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


def _trust(service: str, account: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": account}},
    }]})


def _wait_stream_active(kinesis, name: str, budget: float = 180.0) -> str:
    deadline = time.monotonic() + budget
    while True:
        summary = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE":
            return summary["StreamARN"]
        if time.monotonic() > deadline:
            raise AssertionError(f"stream stayed {summary['StreamStatus']!r}, never ACTIVE")
        time.sleep(2)


def _drop_stream(kinesis, name: str) -> None:
    kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            kinesis.describe_stream_summary(StreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the stream was still listed two minutes after its delete")


def _drop_channel(kinesis, arn: str) -> None:
    kinesis.delete_channel(ChannelARN=arn)
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            kinesis.describe_channel(ChannelARN=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the channel was still described two minutes after its delete")


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _stream_channels(kinesis, stream_arn: str) -> list[str]:
    arns, kwargs = [], {"StreamFilter": [{"StreamARN": stream_arn}]}
    while True:
        page = kinesis.list_channels(**kwargs)
        arns += [c["ChannelARN"] for c in page["ChannelSummaries"]]
        if not page.get("NextToken"):
            return arns
        kwargs = {"NextToken": page["NextToken"]}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateChannel refuses a service execution role whose trust policy names another service,
    creating no channel; once the trust names kinesis.amazonaws.com the same request creates a
    channel that reaches ACTIVE under that role.

    Reference: https://docs.aws.amazon.com/streams/latest/dev/data-delivery-iam.html
    Reference: https://docs.aws.amazon.com/streams/latest/dev/data-delivery-s3-create.html
    """
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    label = {"Key": "sim2real", "Value": CHECK}

    bucket = ctx.unique_name("sim2real-xsvc-chtrust-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [label]})
    bucket_arn = f"arn:aws:s3:::{bucket}"

    stream = ctx.unique_name("sim2real-xsvc-chtrust-")
    kinesis.create_stream(StreamName=stream, StreamModeDetails={"StreamMode": "ON_DEMAND"},
                          Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: _drop_stream(kinesis, stream), "ResourceNotFoundException"))
    stream_arn = _wait_stream_active(kinesis, stream)

    # The role's permissions are complete; only its trust names the wrong service.
    role = ctx.unique_name("sim2real-xsvc-chtrust-")
    role_arn = iam.create_role(RoleName=role, Tags=[label],
                               AssumeRolePolicyDocument=_trust("firehose.amazonaws.com", ctx.account),
                               )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": [bucket_arn, f"{bucket_arn}/*"], "Action": [
            "s3:ListBucket", "s3:ListBucketMultipartUploads", "s3:GetBucketLocation",
            "s3:PutObject", "s3:GetObject", "s3:AbortMultipartUpload", "s3:CreateMultipartUpload",
            "s3:UploadPart", "s3:CompleteMultipartUpload", "s3:ListMultipartUploadParts"]},
        {"Effect": "Allow", "Resource": [stream_arn, f"{stream_arn}/*"], "Action": [
            "kinesis:DescribeStream", "kinesis:DescribeStreamSummary", "kinesis:ListShards",
            "kinesis:GetShardIterator", "kinesis:GetRecords", "kinesis:SubscribeToShard",
            "kinesis:RegisterStreamConsumer", "kinesis:DescribeStreamConsumer",
            "kinesis:DeregisterStreamConsumer"]},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="channel", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="channel"),
                             "NoSuchEntity"))

    channel_name = ctx.unique_name("sim2real-xsvc-chtrust-")
    request = {
        "ChannelName": channel_name,
        "ServiceExecutionRoleARN": role_arn,
        "StreamConfigurationList": [
            {"StreamARN": stream_arn, "RecordConfiguration": {"RecordFormatType": "JSON"}}],
        "S3DestinationConfiguration": {
            "StorageConfiguration": {"BucketARN": bucket_arn, "ExpectedBucketOwner": ctx.account,
                                     "CompressionType": "NONE"},
            "DataFreshnessInSeconds": 300,
        },
        "Tags": {"sim2real": CHECK},
    }

    got = _refusal(lambda: kinesis.create_channel(**request))
    assert got == ("ValidationException", _UNASSUMABLE), (
        f"CreateChannel with a role trusting another service answered {got!r}"
    )
    leaked = _stream_channels(kinesis, stream_arn)
    assert leaked == [], f"the refused CreateChannel still left {len(leaked)} channel(s) on the stream"

    iam.update_assume_role_policy(RoleName=role,
                                  PolicyDocument=_trust("kinesis.amazonaws.com", ctx.account))
    channel_arn = None
    delay = 2.0
    for attempt in range(10):
        try:
            channel_arn = kinesis.create_channel(**request)["ChannelDescription"]["ChannelARN"]
            break
        except ClientError as exc:
            # The corrected trust reaches the service after IAM propagates it.
            if exc.response["Error"].get("Message") != _UNASSUMABLE or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 15.0)
    ctx.on_cleanup(_teardown(lambda arn=channel_arn: _drop_channel(kinesis, arn),
                             "ResourceNotFoundException"))
    # A channel ARN ends in an id the service generates, not in the channel's name.
    arn_form = (rf"arn:aws[a-z-]*:kinesis:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
                r":channel/[a-z0-9]+")
    assert re.fullmatch(arn_form, channel_arn), (
        f"CreateChannel returned ARN {channel_arn!r}, not the channel ARN form"
    )

    deadline = time.monotonic() + 600
    while (desc := kinesis.describe_channel(ChannelARN=channel_arn)["ChannelDescription"])[
            "ChannelStatus"] != "ACTIVE":
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the channel under the corrected role stayed {desc['ChannelStatus']!r}, never ACTIVE"
            )
        time.sleep(2)
    assert desc["ServiceExecutionRoleARN"] == role_arn, "the ACTIVE channel names another role"
    deadline = time.monotonic() + 60
    while (listed := _stream_channels(kinesis, stream_arn)) != [channel_arn]:
        if time.monotonic() > deadline:
            raise AssertionError(f"ListChannels for the stream lists {len(listed)} channel(s), not ours alone")
        time.sleep(2)

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
