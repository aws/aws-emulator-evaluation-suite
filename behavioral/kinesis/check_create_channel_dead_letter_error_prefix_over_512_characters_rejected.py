"""create-channel-dead-letter-error-prefix-over-512-characters-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-channel-dead-letter-error-prefix-over-512-characters-rejected"
GROUP = "validation"
SERVICES = ["kinesis"]

_PREFIX_MAX = 512
_ROLE_NOT_ASSUMABLE = (
    "Unable to assume the service execution role. Verify that the role exists and the trust "
    "policy allows Kinesis service principal and sts:AssumeRole permissions."
)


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


def _refused(fn):
    """(code, message) of a call that must fail; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _prefix(length: int) -> str:
    """An S3 key prefix of exactly ``length`` characters, ending in the '/' AWS requires."""
    head = "dlq/failed-records/"
    return head + "r" * (length - len(head) - 1) + "/"


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _stream_summary(kinesis, name: str) -> dict:
    return kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]


def _wait_stream_active(kinesis, name: str, budget_s: float = 240.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        summary = _stream_summary(kinesis, name)
        if summary["StreamStatus"] == "ACTIVE":
            return summary
        if time.monotonic() > deadline:
            raise AssertionError(f"stream still {summary['StreamStatus']!r} after {budget_s}s")
        time.sleep(2)


def _delete_stream(kinesis, name: str, budget_s: float = 240.0) -> None:
    try:
        kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            _stream_summary(kinesis, name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"stream {name!r} still present {budget_s}s after DeleteStream")


def _channel_gone(kinesis, arn: str, budget_s: float = 300.0):
    """Poll DescribeChannel until it answers ResourceNotFoundException; return (code, message)."""
    deadline = time.monotonic() + budget_s
    status = None
    while time.monotonic() < deadline:
        try:
            status = kinesis.describe_channel(ChannelARN=arn)["ChannelDescription"]["ChannelStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
            raise
        time.sleep(2)
    raise AssertionError(f"channel still describable after {budget_s}s, last status {status!r}")


def _delete_channel(kinesis, arn: str) -> None:
    try:
        kinesis.delete_channel(ChannelARN=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _channel_gone(kinesis, arn)


def _create_channel(kinesis, request: dict) -> dict:
    """CreateChannel, waiting out the propagation of a just-created role (bounded attempts)."""
    delay = 2.0
    for _ in range(10):
        try:
            return kinesis.create_channel(**request)["ChannelDescription"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or err.get("Message") != _ROLE_NOT_ASSUMABLE:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("the channel role never became assumable after 10 attempts")


def _wait_channel_active(kinesis, arn: str, budget_s: float = 300.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        described = kinesis.describe_channel(ChannelARN=arn)["ChannelDescription"]
        status = described["ChannelStatus"]
        if status == "ACTIVE":
            return described
        assert status != "FAILED", f"channel reached FAILED: {described.get('ChannelStatusReason')!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"channel still {status!r} after {budget_s}s")
        time.sleep(2)


def _channel_names(kinesis) -> set:
    names = set()
    for page in kinesis.get_paginator("list_channels").paginate():
        names.update(c["ChannelName"] for c in page["ChannelSummaries"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A channel's dead-letter ErrorOutputPrefix may be 512 characters but not 513: the longer one
    is refused and creates no channel, the 512-character one yields an ACTIVE channel that reports
    the prefix back unchanged.

    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_DeadLetterQueueS3Configuration.html
    """
    kinesis = ctx.client("kinesis")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-behav-kdlq-").lower()
    create_args = {"Bucket": bucket}
    # us-east-1 is the one Region where S3 refuses an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_bucket_then_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    bucket_arn = f"arn:aws:s3:::{bucket}"

    role = ctx.unique_name("sim2real-behav-kdlq-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "kinesis.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {
                "StringEquals": {"aws:SourceAccount": ctx.account},
                "ArnLike": {"aws:SourceArn": f"arn:aws:kinesis:{ctx.region}:{ctx.account}:channel/*"},
            },
        }],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    # The documented delivery-role grants: list and write the delivery bucket, which also holds
    # the dead-letter prefix here.
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:ListBucketMultipartUploads"],
             "Resource": [bucket_arn, f"{bucket_arn}/*"]},
            {"Effect": "Allow",
             "Action": [
                 "s3:PutObject", "s3:CreateMultipartUpload", "s3:UploadPart",
                 "s3:CompleteMultipartUpload", "s3:ListMultipartUploads",
                 "s3:ListMultipartUploadParts",
             ],
             "Resource": f"{bucket_arn}/*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="channel-delivery", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="channel-delivery"),
        "NoSuchEntity",
    ))

    stream = ctx.unique_name("sim2real-behav-kdlq-src-")
    kinesis.create_stream(StreamName=stream, StreamModeDetails={"StreamMode": "ON_DEMAND"})
    ctx.on_cleanup(lambda s=stream: _delete_stream(kinesis, s))
    stream_arn = _wait_stream_active(kinesis, stream)["StreamARN"]

    channel = ctx.unique_name("sim2real-behav-kdlq-ch-")

    def request(prefix: str) -> dict:
        return {
            "ChannelName": channel,
            "ServiceExecutionRoleARN": role_arn,
            "StreamConfigurationList": [
                {"StreamARN": stream_arn, "RecordConfiguration": {"RecordFormatType": "STRING"}}
            ],
            "S3DestinationConfiguration": {
                "StorageConfiguration": {
                    "BucketARN": bucket_arn,
                    "ExpectedBucketOwner": ctx.account,
                    "CompressionType": "NONE",
                },
                "DeadLetterQueueS3Configuration": {
                    "BucketARN": bucket_arn,
                    "ExpectedBucketOwner": ctx.account,
                    "ErrorOutputPrefix": prefix,
                },
            },
            "Tags": {"sim2real": CHECK},
        }

    too_long = _prefix(_PREFIX_MAX + 1)
    code, message = _refused(lambda: kinesis.create_channel(**request(too_long)))
    expected = (
        "1 validation error detected: Value at "
        "'s3DestinationConfiguration.deadLetterQueueS3Configuration.errorOutputPrefix' failed to "
        f"satisfy constraint: Member must have length less than or equal to {_PREFIX_MAX}"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"a {_PREFIX_MAX + 1}-character ErrorOutputPrefix answered {code!r} {message!r}"
    )
    assert channel not in _channel_names(kinesis), "the refused CreateChannel left a channel listed"
    count = _stream_summary(kinesis, stream)["ChannelCount"]
    assert count == 0, f"the source stream reports ChannelCount {count!r} after the refusal"

    at_limit = _prefix(_PREFIX_MAX)
    created = _create_channel(kinesis, request(at_limit))
    channel_arn = created["ChannelARN"]
    ctx.on_cleanup(lambda a=channel_arn: _delete_channel(kinesis, a))
    assert created["ChannelName"] == channel, f"CreateChannel named {created['ChannelName']!r}"

    described = _wait_channel_active(kinesis, channel_arn)
    dlq = described["S3DestinationConfiguration"]["DeadLetterQueueS3Configuration"]
    assert dlq["ErrorOutputPrefix"] == at_limit, (
        f"the ACTIVE channel reports an ErrorOutputPrefix of {len(dlq['ErrorOutputPrefix'])} "
        f"characters ({dlq['ErrorOutputPrefix'][:40]!r}...), not the {_PREFIX_MAX} it was given"
    )
    assert dlq["BucketARN"] == bucket_arn, f"dead-letter BucketARN came back as {dlq['BucketARN']!r}"
    assert channel in _channel_names(kinesis), "the ACTIVE channel is missing from ListChannels"
    count = _stream_summary(kinesis, stream)["ChannelCount"]
    assert count == 1, f"the source stream reports ChannelCount {count!r} with one channel attached"

    kinesis.delete_channel(ChannelARN=channel_arn)
    code, message = _channel_gone(kinesis, channel_arn)
    assert code == "ResourceNotFoundException", (
        f"DescribeChannel of the deleted channel answered {code!r}"
    )
    fixed_parts = (
        message.startswith("Channel "),
        f" {created['ChannelId']} " in message,
        " under account " in message,
        message.endswith(" not found."),
    )
    assert all(fixed_parts), (
        "the ResourceNotFoundException message for the deleted channel lacks its fixed wording "
        f"('Channel ', the channel id, ' under account ', ' not found.'): {len(message)} characters"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
