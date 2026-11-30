"""multibyte-utf8-log-line-survives-the-gzip-record-byte-for-byte."""
from __future__ import annotations

import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "multibyte-utf8-log-line-survives-the-gzip-record-byte-for-byte"
GROUP = "subscription-delivery"
SERVICES = ["kinesis", "logs"]

# Two-, three- and four-byte UTF-8 sequences, a tab and a JSON-significant quote and backslash.
_LINE = 'café — 日本語 ✓ \U0001f680\tquote:" slash:\\ end'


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


def _remove_stream(kinesis, name: str) -> None:
    """Delete the stream, then wait for Kinesis to stop describing it."""
    try:
        kinesis.delete_stream(StreamName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    kinesis.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _remove_role(iam, role: str, policy: str) -> None:
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _attach_filter(logs, group: str, name: str, stream_arn: str, role_arn: str) -> None:
    """PutSubscriptionFilter, retried a bounded number of times while the new role propagates."""
    pause = 2.0
    for attempt in range(10):
        try:
            logs.put_subscription_filter(
                logGroupName=group, filterName=name, filterPattern="",
                destinationArn=stream_arn, roleArn=role_arn,
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.6, 15.0)


def _first_data_record(kinesis, iterator: str, budget_s: float = 150.0) -> bytes:
    """The raw bytes of the first record on the shard whose envelope is a DATA_MESSAGE."""
    deadline = time.monotonic() + budget_s
    while True:
        out = kinesis.get_records(ShardIterator=iterator, Limit=100)
        for rec in out["Records"]:
            raw = rec["Data"]
            assert raw[:2] == b"\x1f\x8b", f"a record is not gzip data: first bytes {raw[:8]!r}"
            if b"DATA_MESSAGE" in gzip.decompress(raw):
                return raw
        if time.monotonic() > deadline:
            raise AssertionError(f"no DATA_MESSAGE record reached the stream within {budget_s}s")
        iterator = out["NextShardIterator"]
        time.sleep(2)


def _oldest_iterator(kinesis, stream: str) -> str:
    """A TRIM_HORIZON iterator on the stream's one shard; the shard listing may trail ACTIVE briefly."""
    pause = 1.0
    for attempt in range(10):
        try:
            shard = kinesis.list_shards(StreamName=stream)["Shards"][0]["ShardId"]
            return kinesis.get_shard_iterator(
                StreamName=stream, ShardId=shard, ShardIteratorType="TRIM_HORIZON"
            )["ShardIterator"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.6, 10.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A log line holding multi-byte UTF-8, a tab, a quote and a backslash reaches a subscribed
    Kinesis stream as one gzip member whose JSON envelope decodes to exactly that line, with
    the account, log group, log stream and filter it was written under.
    """
    logs = ctx.client("logs")
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    tag = {"sim2real": CHECK}

    stream_name = ctx.unique_name("sim2real-xsvc-utf8-")
    kinesis.create_stream(
        StreamName=stream_name, ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags=tag,
    )
    ctx.on_cleanup(lambda: _remove_stream(kinesis, stream_name))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream_name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    summary = kinesis.describe_stream_summary(StreamName=stream_name)["StreamDescriptionSummary"]
    assert summary["StreamStatus"] == "ACTIVE", f"stream status {summary['StreamStatus']!r}"
    stream_arn = summary["StreamARN"]

    role = ctx.unique_name("sim2real-xsvc-utf8-")
    policy = "deliver-to-stream"
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "logs.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _remove_role(iam, role, policy))
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "kinesis:PutRecord", "Resource": stream_arn}],
    }))

    group = ctx.unique_name("/sim2real-xsvc/utf8-")
    logs.create_log_group(logGroupName=group, tags=tag)
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    log_stream = "unicode-writer"
    logs.create_log_stream(logGroupName=group, logStreamName=log_stream)

    iterator = _oldest_iterator(kinesis, stream_name)

    filter_name = "every-line"
    _attach_filter(logs, group, filter_name, stream_arn, role_arn)
    ctx.on_cleanup(_teardown(
        lambda: logs.delete_subscription_filter(logGroupName=group, filterName=filter_name),
        "ResourceNotFoundException"))

    stamp = int(time.time() * 1000)
    put = logs.put_log_events(
        logGroupName=group, logStreamName=log_stream,
        logEvents=[{"timestamp": stamp, "message": _LINE}],
    )
    assert "rejectedLogEventsInfo" not in put, f"the line was rejected: {put['rejectedLogEventsInfo']!r}"

    raw = _first_data_record(kinesis, iterator)
    body = gzip.decompress(raw)
    text = body.decode("utf-8")
    envelope = json.loads(text)
    assert envelope["messageType"] == "DATA_MESSAGE", f"messageType {envelope['messageType']!r}"
    assert envelope["owner"] == ctx.account, "the envelope owner is not the writing account"
    assert envelope["logGroup"] == group, f"logGroup {envelope['logGroup']!r}, expected {group!r}"
    assert envelope["logStream"] == log_stream, (
        f"logStream {envelope['logStream']!r}, expected {log_stream!r}"
    )
    assert envelope["subscriptionFilters"] == [filter_name], (
        f"subscriptionFilters {envelope['subscriptionFilters']!r}, expected [{filter_name!r}]"
    )
    events = envelope["logEvents"]
    assert len(events) == 1, f"{len(events)} log events in the envelope, expected 1"
    assert events[0]["message"] == _LINE, (
        f"delivered message {events[0]['message']!r} differs from the written {_LINE!r}"
    )
    assert events[0]["timestamp"] == stamp, (
        f"delivered timestamp {events[0]['timestamp']!r}, expected {stamp}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
