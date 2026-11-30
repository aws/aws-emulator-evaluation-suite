"""list-channels-summary-agrees-with-describe-channel."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-channels-summary-agrees-with-describe-channel"
GROUP = "state-machine"
SERVICES = ["kinesis"]

_SHARED = ("ChannelARN", "ChannelCreationTimestamp", "ChannelId", "ChannelName", "ChannelStatus")
_RETRYABLE = frozenset({"AccessDeniedException", "InvalidArgumentException", "ValidationException"})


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


def _target_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-chsum-").lower()
    args = {"Bucket": name}
    # us-east-1 is the S3 default Region, where CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda: _remove_bucket(s3, name), "NoSuchBucket"))
    return name


def _remove_bucket(s3, name: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=name, Key=obj["Key"])
    s3.delete_bucket(Bucket=name)


def _writer_role(ctx, iam, bucket: str) -> str:
    name = ctx.unique_name("sim2real-chsum-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "kinesis.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
         "Resource": f"arn:aws:s3:::{bucket}"},
        {"Effect": "Allow", "Action": ["s3:PutObject", "s3:AbortMultipartUpload"],
         "Resource": f"arn:aws:s3:::{bucket}/*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="write-target", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="write-target"), "NoSuchEntity"
    ))
    return arn


def _stream(ctx, kinesis, prefix: str) -> dict:
    name = ctx.unique_name(prefix)
    kinesis.create_stream(StreamName=name, StreamModeDetails={"StreamMode": "ON_DEMAND"},
                          Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True),
        "ResourceNotFoundException",
    ))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    return kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]


def _summaries(kinesis, stream_arn: str) -> list[dict]:
    """Every ListChannels summary for one source stream, across all pages."""
    found: list[dict] = []
    token = None
    while True:
        args = {"StreamFilter": [{"StreamARN": stream_arn}]}
        if token:
            args["NextToken"] = token
        page = kinesis.list_channels(**args)
        found.extend(page["ChannelSummaries"])
        token = page.get("NextToken")
        if not token:
            return found


def _create(kinesis, **request) -> dict:
    """CreateChannel, retried with backoff while the new role propagates."""
    for attempt in range(9):
        try:
            return kinesis.create_channel(**request)["ChannelDescription"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _RETRYABLE or attempt == 8:
                raise
            time.sleep(min(2 ** (attempt + 1), 20))
    raise AssertionError("unreachable: the retry loop returns or raises")


def _active(kinesis, arn: str, budget_s: float, cap_s: float | None = None) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        desc = kinesis.describe_channel(ChannelARN=arn)["ChannelDescription"]
        if desc["ChannelStatus"] in ("ACTIVE", "FAILED"):
            return desc
        if time.monotonic() > deadline:
            if cap_s is not None and budget_s < cap_s:
                raise TimeoutError(
                    f"channel still {desc['ChannelStatus']!r} after {budget_s:.0f}s: the run "
                    "budget ended first; not graded"
                )
            raise AssertionError(f"channel still {desc['ChannelStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _delete_channel(kinesis, arn: str, budget_s: float, cap_s: float | None = None) -> None:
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


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A channel's ListChannels summary agrees with DescribeChannel on its identity, timestamps and
    status, names its S3 destination type and source stream, and is listed only under that stream.
    """
    kinesis = ctx.client("kinesis")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = _target_bucket(ctx, s3)
    role_arn = _writer_role(ctx, iam, bucket)
    source = _stream(ctx, kinesis, "sim2real-chsum-src-")
    unrelated = _stream(ctx, kinesis, "sim2real-chsum-other-")

    name = ctx.unique_name("sim2real-chsum-ch-")
    created = _create(
        kinesis,
        ChannelName=name,
        ServiceExecutionRoleARN=role_arn,
        StreamConfigurationList=[{"StreamARN": source["StreamARN"],
                                  "RecordConfiguration": {"RecordFormatType": "STRING"}}],
        S3DestinationConfiguration={"StorageConfiguration": {
            "BucketARN": f"arn:aws:s3:::{bucket}", "ExpectedBucketOwner": ctx.account,
            "CompressionType": "NONE",
        }},
        Tags={"sim2real": CHECK},
    )
    arn = created["ChannelARN"]
    ctx.on_cleanup(_teardown(lambda: _delete_channel(kinesis, arn, budget_s=50), "ResourceNotFoundException"))
    _assert_channel_ids(ctx, created)

    desc = _active(kinesis, arn, _budget_s(ctx, 300.0, 90.0), 300.0)
    assert desc["ChannelStatus"] == "ACTIVE", (
        f"channel settled as {desc['ChannelStatus']!r}: {desc.get('ChannelStatusReason')!r}"
    )

    # ListChannels may trail DescribeChannel; poll until the summary is present and settled.
    timeout_s = _budget_s(ctx, 120.0, 60.0)
    deadline = time.monotonic() + timeout_s
    while True:
        mine = [s for s in _summaries(kinesis, source["StreamARN"]) if s["ChannelARN"] == arn]
        if mine and mine[0]["ChannelStatus"] == "ACTIVE":
            break
        if time.monotonic() > deadline:
            if timeout_s < 120.0:
                raise TimeoutError(
                    "ListChannels never showed the channel ACTIVE: the run budget ended first; "
                    "not graded"
                )
            raise AssertionError(
                f"ListChannels never showed the channel ACTIVE: {[s['ChannelStatus'] for s in mine]!r}"
            )
        time.sleep(2)
    assert len(mine) == 1, f"the channel is listed {len(mine)} times under its source stream"
    summary = mine[0]
    desc = kinesis.describe_channel(ChannelARN=arn)["ChannelDescription"]

    for field in _SHARED:
        assert summary[field] == desc[field], (
            f"{field}: ListChannels has {summary[field]!r}, DescribeChannel has {desc[field]!r}"
        )
    assert summary.get("ChannelStatusReason") == desc.get("ChannelStatusReason"), (
        f"ChannelStatusReason: ListChannels {summary.get('ChannelStatusReason')!r}, "
        f"DescribeChannel {desc.get('ChannelStatusReason')!r}"
    )
    assert summary["ChannelDestinationType"] == "S3", (
        f"ChannelDestinationType {summary['ChannelDestinationType']!r}, expected 'S3'"
    )
    described_streams = [
        {"StreamARN": s["StreamARN"], "StreamCreationTimestamp": s["StreamCreationTimestamp"]}
        for s in desc["StreamConfigurationList"]
    ]
    assert summary["Streams"] == described_streams, (
        f"Streams {summary['Streams']!r} differ from DescribeChannel's {described_streams!r}"
    )
    assert summary["Streams"][0]["StreamCreationTimestamp"] == source["StreamCreationTimestamp"], (
        "the summary's StreamCreationTimestamp is not the source stream's creation time"
    )

    elsewhere = [s for s in _summaries(kinesis, unrelated["StreamARN"]) if s["ChannelARN"] == arn]
    assert elsewhere == [], (
        f"filtering by a stream the channel does not read still lists it: {len(elsewhere)} item(s)"
    )

    _delete_channel(kinesis, arn, budget_s=_budget_s(ctx, 240.0, 60.0), cap_s=240.0)
    # ListChannels may keep listing a deleted channel briefly; poll until it drops out.
    timeout_s = _budget_s(ctx, 120.0, 30.0)
    deadline = time.monotonic() + timeout_s
    while True:
        after = [c for c in (x["ChannelARN"] for x in _summaries(kinesis, source["StreamARN"])) if c == arn]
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
