"""create-channel-with-both-s3-and-s3-tables-destinations-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-channel-with-both-s3-and-s3-tables-destinations-rejected"
GROUP = "validation"
SERVICES = ["kinesis"]

_EXPECTED = (
    "ValidationException",
    "Exactly one of S3DestinationConfiguration or S3TablesDestinationConfiguration is required.",
)
_ROLE_NOT_READY = frozenset({"AccessDeniedException", "InvalidArgumentException"})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-chboth-").lower()
    args = {"Bucket": name}
    # us-east-1 is the S3 default Region, where CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda: _empty_then_delete(s3, name), "NoSuchBucket"))
    return name


def _empty_then_delete(s3, name: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=name, Key=obj["Key"])
    s3.delete_bucket(Bucket=name)


def _role(ctx, iam, bucket: str) -> str:
    name = ctx.unique_name("sim2real-chboth-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "kinesis.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
         "Resource": f"arn:aws:s3:::{bucket}"},
        {"Effect": "Allow", "Action": ["s3:PutObject", "s3:AbortMultipartUpload"],
         "Resource": f"arn:aws:s3:::{bucket}/*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="deliver", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="deliver"), "NoSuchEntity"
    ))
    return arn


def _channel_names(kinesis, stream_arn: str) -> list[str]:
    names: list[str] = []
    token = None
    while True:
        args = {"StreamFilter": [{"StreamARN": stream_arn}]}
        if token:
            args["NextToken"] = token
        page = kinesis.list_channels(**args)
        names.extend(s["ChannelName"] for s in page["ChannelSummaries"])
        token = page.get("NextToken")
        if not token:
            return names


def _drop_channel(kinesis, arn: str, budget_s: float, cap_s: float | None = None) -> None:
    """Delete the channel and wait until DescribeChannel no longer finds it."""
    kinesis.delete_channel(ChannelARN=arn)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            kinesis.describe_channel(ChannelARN=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            if cap_s is not None and budget_s < cap_s:
                raise TimeoutError(
                    f"channel still described {budget_s:.0f}s after DeleteChannel: the run budget "
                    "ended first; not graded"
                )
            raise AssertionError(f"channel still described {budget_s:.0f}s after DeleteChannel")
        time.sleep(2)


def _assert_channel_ids(ctx, created: dict) -> None:
    """ChannelId is lowercase alphanumeric; ChannelARN is this Region and account's channel/<ChannelId>."""
    cid = created["ChannelId"]
    assert re.fullmatch(r"[a-z0-9]{1,64}", cid), (
        f"ChannelId is not 1-64 lowercase alphanumerics (length {len(cid)})"
    )
    expected = f"arn:aws:kinesis:{ctx.region}:{ctx.account}:channel/{cid}"
    assert created["ChannelARN"] == expected, (
        f"ChannelARN is not this Region and account's channel/<ChannelId> "
        f"(length {len(created['ChannelARN'])})"
    )


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s``, cut to time left less ``reserve_s``, never under half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateChannel naming both an S3 and an S3 Tables destination is refused and creates nothing;
    the same request with the S3 destination alone creates the channel under the same name.
    """
    kinesis = ctx.client("kinesis")
    bucket = _bucket(ctx, ctx.client("s3"))
    role_arn = _role(ctx, ctx.client("iam"), bucket)

    stream_name = ctx.unique_name("sim2real-chboth-src-")
    kinesis.create_stream(StreamName=stream_name, StreamModeDetails={"StreamMode": "ON_DEMAND"},
                          Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: kinesis.delete_stream(StreamName=stream_name, EnforceConsumerDeletion=True),
        "ResourceNotFoundException",
    ))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream_name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    stream_arn = kinesis.describe_stream_summary(
        StreamName=stream_name
    )["StreamDescriptionSummary"]["StreamARN"]

    name = ctx.unique_name("sim2real-chboth-ch-")
    request = {
        "ChannelName": name,
        "ServiceExecutionRoleARN": role_arn,
        "StreamConfigurationList": [{"StreamARN": stream_arn,
                                     "RecordConfiguration": {"RecordFormatType": "JSON"}}],
        "S3DestinationConfiguration": {"StorageConfiguration": {
            "BucketARN": f"arn:aws:s3:::{bucket}", "ExpectedBucketOwner": ctx.account,
            "CompressionType": "NONE",
        }},
        "Tags": {"sim2real": CHECK},
    }
    both = dict(request)
    both["S3TablesDestinationConfiguration"] = {
        "DeadLetterQueueS3Configuration": {
            "BucketARN": f"arn:aws:s3:::{bucket}", "ExpectedBucketOwner": ctx.account,
        },
        "S3TablesConfigurationList": [{
            "TableBucketARN": f"arn:aws:s3tables:{ctx.region}:{ctx.account}:bucket/{bucket}",
            "Namespace": "events", "TableName": "records", "CompressionType": "ZSTD",
        }],
    }

    got = _refusal(lambda: kinesis.create_channel(**both))
    assert got == _EXPECTED, f"CreateChannel with both destinations answered {got!r}, expected {_EXPECTED!r}"
    assert name not in _channel_names(kinesis, stream_arn), (
        "the refused CreateChannel still left a channel listed under the source stream"
    )

    created = None
    for attempt in range(9):
        try:
            created = kinesis.create_channel(**request)["ChannelDescription"]
            break
        except ClientError as exc:
            # A role and policy created moments ago may not yet be assumable or effective.
            err = exc.response["Error"]
            settling = err["Code"] in _ROLE_NOT_READY or (
                err["Code"] == "ValidationException"
                and err["Message"].startswith(("Unable to assume the service execution role",
                                               "Unable to access the S3 bucket"))
            )
            if not settling or attempt == 8:
                raise
            time.sleep(min(2 ** (attempt + 1), 20))
    assert created is not None, "CreateChannel with the S3 destination alone returned nothing"
    arn = created["ChannelARN"]
    ctx.on_cleanup(_teardown(lambda: _drop_channel(kinesis, arn, budget_s=50), "ResourceNotFoundException"))
    _assert_channel_ids(ctx, created)

    timeout_s = _budget_s(ctx, 300.0, 90.0)
    deadline = time.monotonic() + timeout_s
    while True:
        desc = kinesis.describe_channel(ChannelARN=arn)["ChannelDescription"]
        if desc["ChannelStatus"] in ("ACTIVE", "FAILED"):
            break
        if time.monotonic() > deadline:
            if timeout_s < 300.0:
                raise TimeoutError(
                    f"channel still {desc['ChannelStatus']!r}: the run budget ended first; "
                    "not graded"
                )
            raise AssertionError(f"channel still {desc['ChannelStatus']!r} after its wait")
        time.sleep(2)
    assert desc["ChannelStatus"] == "ACTIVE", (
        f"the S3-only channel settled as {desc['ChannelStatus']!r}: {desc.get('ChannelStatusReason')!r}"
    )
    assert desc["ChannelName"] == name, f"the S3-only channel is named {desc['ChannelName']!r}"
    assert "S3DestinationConfiguration" in desc and "S3TablesDestinationConfiguration" not in desc, (
        f"the S3-only channel describes destinations {sorted(k for k in desc if 'Destination' in k)!r}"
    )
    # The read that showed the refused name absent must list it once the legal create lands.
    timeout_s = _budget_s(ctx, 120.0, 90.0)
    deadline = time.monotonic() + timeout_s
    while True:
        listed = _channel_names(kinesis, stream_arn)
        if name in listed or time.monotonic() > deadline:
            break
        time.sleep(2)
    if name not in listed and timeout_s < 120.0:
        raise TimeoutError(
            "ListChannels does not list the S3-only channel: the run budget ended first; not graded"
        )
    assert listed.count(name) == 1, (
        f"ListChannels lists the S3-only channel {listed.count(name)} time(s), expected once"
    )

    _drop_channel(kinesis, arn, budget_s=_budget_s(ctx, 240.0, 60.0), cap_s=240.0)
    # ListChannels may keep listing a deleted channel briefly; poll until it drops out.
    timeout_s = _budget_s(ctx, 120.0, 30.0)
    deadline = time.monotonic() + timeout_s
    while True:
        after = [c for c in _channel_names(kinesis, stream_arn) if c == name]
        if not after or time.monotonic() > deadline:
            break
        time.sleep(2)
    if after and timeout_s < 120.0:
        raise TimeoutError(
            "ListChannels still lists the deleted channel: the run budget ended first; not graded"
        )
    assert after == [], f"ListChannels still lists the deleted channel {len(after)} time(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
