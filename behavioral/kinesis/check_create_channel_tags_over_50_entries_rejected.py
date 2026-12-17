"""create-channel-tags-over-50-entries-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-channel-tags-over-50-entries-rejected"
GROUP = "validation"
SERVICES = ["kinesis"]

# The refusals a just-created role and its inline policy answer until IAM has propagated them.
_ROLE_PENDING = (
    "Unable to assume the service execution role. Verify that the role exists and the trust "
    "policy allows Kinesis service principal and sts:AssumeRole permissions.",
)
_MODEL_TAG_MAX = 200
_TAG_CAP = 50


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


def _refusal(fn):
    """(code, message) of a call that must be refused; an answer instead fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but answered {sorted(answer)!r}")


def _make_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-behav-kch-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda b=bucket: _purge_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _purge_bucket(s3, bucket: str) -> None:
    """Remove every object version the delivery may have written, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = page.get("Versions", []) + page.get("DeleteMarkers", [])
        for item in doomed:
            s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _make_role(ctx, iam, statements: list) -> str:
    """A role only Kinesis channels of this account may assume, with an inline delivery policy."""
    name = ctx.unique_name("sim2real-behav-kch-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "kinesis.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {
            "StringEquals": {"aws:SourceAccount": ctx.account},
            "ArnLike": {"aws:SourceArn": f"arn:aws:kinesis:{ctx.region}:{ctx.account}:channel/*"},
        },
    }]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=name: iam.delete_role(RoleName=r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="delivery",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(lambda r=name: iam.delete_role_policy(RoleName=r, PolicyName="delivery"),
                             "NoSuchEntity"))
    return arn


def _bucket_statements(bucket_arn: str) -> list:
    return [
        {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:ListBucketMultipartUploads"],
         "Resource": bucket_arn},
        {"Effect": "Allow", "Resource": f"{bucket_arn}/*",
         "Action": ["s3:PutObject", "s3:CreateMultipartUpload", "s3:UploadPart",
                    "s3:CompleteMultipartUpload", "s3:ListMultipartUploads",
                    "s3:ListMultipartUploadParts", "s3:AbortMultipartUpload"]},
    ]


def _poll(read, done, what: str, budget_s: float = 300.0):
    """``read()`` until ``done(value)``; a read reads first and then waits at most 2 s."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _stream_gone(kin, name: str) -> bool:
    try:
        kin.describe_stream_summary(StreamName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _drop_stream(kin, name: str) -> None:
    try:
        kin.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _poll(lambda: _stream_gone(kin, name), bool, f"stream {name!r} gone")


def _make_stream(ctx, kin) -> str:
    name = ctx.unique_name("sim2real-behav-kch-src-")
    kin.create_stream(StreamName=name, StreamModeDetails={"StreamMode": "ON_DEMAND"},
                      Tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda s=name: _drop_stream(kin, s))
    summary = _poll(lambda: kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"],
                    lambda d: d["StreamStatus"] == "ACTIVE", "stream ACTIVE")
    return summary["StreamARN"]


def _channel_state(kin, arn: str):
    """The channel's status, or None once DescribeChannel no longer finds it."""
    try:
        return kin.describe_channel(ChannelARN=arn)["ChannelDescription"]["ChannelStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _drop_channel(kin, arn: str) -> None:
    try:
        kin.delete_channel(ChannelARN=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _poll(lambda: _channel_state(kin, arn), lambda s: s is None, "channel gone")


def _create_channel(kin, request: dict) -> dict:
    """CreateChannel, retried (at most 10 times, backing off) while the new role is not assumable."""
    pause = 2.0
    for _ in range(10):
        try:
            return kin.create_channel(**request)["ChannelDescription"]
        except ClientError as exc:
            error = exc.response["Error"]
            if error["Code"] != "ValidationException" or error.get("Message") not in _ROLE_PENDING:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError("the delivery role was still not assumable after 10 CreateChannel attempts")



def _tag_map(count: int) -> dict:
    """``count`` tags: the sim2real marker plus numbered filler keys."""
    tags_ = {"sim2real": CHECK}
    tags_.update({f"fill-{n:03d}": f"v{n}" for n in range(1, count)})
    return tags_


def _channel_arn_named(kin, name: str):
    for page in kin.get_paginator("list_channels").paginate():
        for item in page["ChannelSummaries"]:
            if item["ChannelName"] == name:
                return item["ChannelARN"]
    return None


def _assert_left_nothing(ctx, kin, name: str, what: str) -> None:
    """A refused create must leave no channel; one that is listed is deleted before failing."""
    arn = _channel_arn_named(kin, name)
    if arn is not None:
        ctx.on_cleanup(lambda a=arn: _drop_channel(kin, a))
    assert arn is None, f"{what} left a listed channel"


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateChannel refuses 201 tags on the request bound and 200 or 51 on the 50-tags-per-resource
    cap, leaving no channel; 50 tags yield an ACTIVE channel whose ListTagsForResource returns them.

    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_CreateChannel.html
    """
    kin = ctx.client("kinesis")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket_arn = f"arn:aws:s3:::{_make_bucket(ctx, s3)}"
    role_arn = _make_role(ctx, iam, _bucket_statements(bucket_arn))
    stream_arn = _make_stream(ctx, kin)
    channel = ctx.unique_name("sim2real-behav-kch-tags-")

    def request(count: int) -> dict:
        return {
            "ChannelName": channel,
            "ServiceExecutionRoleARN": role_arn,
            "StreamConfigurationList": [
                {"StreamARN": stream_arn, "RecordConfiguration": {"RecordFormatType": "STRING"}}
            ],
            "S3DestinationConfiguration": {"StorageConfiguration": {
                "BucketARN": bucket_arn, "ExpectedBucketOwner": ctx.account, "CompressionType": "NONE",
            }},
            "Tags": _tag_map(count),
        }

    code, message = _refusal(lambda: kin.create_channel(**request(_MODEL_TAG_MAX + 1)))
    expected = (
        "1 validation error detected: Value at 'tags' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_MODEL_TAG_MAX}"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"CreateChannel with {_MODEL_TAG_MAX + 1} tags answered {code!r} {message!r}"
    )
    _assert_left_nothing(ctx, kin, channel, f"the refused {_MODEL_TAG_MAX + 1}-tag CreateChannel")

    head = f"Failed to add tags to resource arn:aws:kinesis:{ctx.region}:{ctx.account}:channel/"
    tail = (
        f" under account {ctx.account} because a given resource cannot have more than "
        f"{_TAG_CAP} tags associated with it."
    )
    for count in (_MODEL_TAG_MAX, _TAG_CAP + 1):
        code, message = _refusal(lambda n=count: _create_channel(kin, request(n)))
        assert code == "ValidationException", f"CreateChannel with {count} tags answered {code!r}"
        assert isinstance(message, str), f"CreateChannel with {count} tags was refused with no message"
        assert re.fullmatch(re.escape(head) + r"[a-z0-9]+" + re.escape(tail), message), (
            f"CreateChannel with {count} tags was refused with {message!r}"
        )
        _assert_left_nothing(ctx, kin, channel, f"the refused {count}-tag CreateChannel")

    created = _create_channel(kin, request(_TAG_CAP))
    channel_arn = created["ChannelARN"]
    ctx.on_cleanup(lambda a=channel_arn: _drop_channel(kin, a))
    _poll(lambda: _channel_state(kin, channel_arn), lambda s: s in ("ACTIVE", "FAILED"), "channel settled")
    state = _channel_state(kin, channel_arn)
    assert state == "ACTIVE", f"the channel with {_TAG_CAP} tags settled as {state!r}"

    listed = kin.list_tags_for_resource(ResourceARN=channel_arn)["Tags"]
    got = {t["Key"]: t["Value"] for t in listed}
    want = _tag_map(_TAG_CAP)
    assert len(listed) == _TAG_CAP, f"ListTagsForResource returned {len(listed)} tags, not {_TAG_CAP}"
    assert got == want, (
        f"the channel's tags differ from the {_TAG_CAP} sent: missing {sorted(set(want) - set(got))[:5]!r}, "
        f"extra {sorted(set(got) - set(want))[:5]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
