"""identical-log-events-reach-the-stream-with-distinct-ids."""
from __future__ import annotations

import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "identical-log-events-reach-the-stream-with-distinct-ids"
GROUP = "subscription-delivery"
SERVICES = ["kinesis", "logs"]

_GZIP_MAGIC = b"\x1f\x8b"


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


def _drop_stream(kinesis, name: str) -> None:
    """Delete the stream and wait until Kinesis no longer describes it."""
    try:
        kinesis.delete_stream(StreamName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    kinesis.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _drop_role(iam, role: str, policy: str) -> None:
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _subscribe(logs, group: str, name: str, stream_arn: str, role_arn: str) -> None:
    """Attach the filter, waiting out the role's IAM propagation (bounded, backed off)."""
    delay = 2.0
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
        time.sleep(delay)
        delay = min(delay * 1.6, 15.0)


def _envelopes(kinesis, iterator: str, want: int, budget_s: float = 150.0) -> list[dict]:
    """Decoded DATA_MESSAGE envelopes from one shard until ``want`` log events have arrived."""
    found: list[dict] = []
    deadline = time.monotonic() + budget_s
    while True:
        out = kinesis.get_records(ShardIterator=iterator, Limit=100)
        for rec in out["Records"]:
            raw = rec["Data"]
            assert raw[:2] == _GZIP_MAGIC, f"stream record is not gzip data: first bytes {raw[:8]!r}"
            env = json.loads(gzip.decompress(raw))
            if env.get("messageType") == "DATA_MESSAGE":
                found.append(env)
        if sum(len(e["logEvents"]) for e in found) >= want:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(
                f"only {sum(len(e['logEvents']) for e in found)} of {want} log events reached "
                f"the stream within {budget_s}s"
            )
        iterator = out["NextShardIterator"]
        time.sleep(2)


def _filtered_ids(logs, group: str, stream: str, want: int, budget_s: float = 60.0) -> list[str]:
    """Every eventId FilterLogEvents reports for the log stream, polled until ``want`` appear."""
    deadline = time.monotonic() + budget_s
    while True:
        ids: list[str] = []
        for page in logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, logStreamNames=[stream]
        ):
            ids.extend(e["eventId"] for e in page["events"])
        if len(ids) >= want or time.monotonic() > deadline:
            return ids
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
    """Two log events with the same timestamp and the same message are both delivered to a
    subscribed Kinesis stream, each with its own id, and those ids are the eventIds the
    log group reports for them, so a consumer can tell genuine duplicates apart.
    """
    logs = ctx.client("logs")
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    tag = {"sim2real": CHECK}

    stream_name = ctx.unique_name("sim2real-xsvc-dupid-")
    kinesis.create_stream(
        StreamName=stream_name, ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags=tag,
    )
    ctx.on_cleanup(lambda: _drop_stream(kinesis, stream_name))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream_name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    summary = kinesis.describe_stream_summary(StreamName=stream_name)["StreamDescriptionSummary"]
    assert summary["StreamStatus"] == "ACTIVE", f"stream status {summary['StreamStatus']!r}"
    stream_arn = summary["StreamARN"]

    role = ctx.unique_name("sim2real-xsvc-dupid-")
    policy = "put-into-own-stream"
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "logs.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringLike": {
                "aws:SourceArn": f"arn:aws:logs:{ctx.region}:{ctx.account}:*"}},
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role, policy))
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "kinesis:PutRecord", "Resource": stream_arn}],
    }))

    group = ctx.unique_name("/sim2real-xsvc/dupid-")
    logs.create_log_group(logGroupName=group, tags=tag)
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    log_stream = "writer-1"
    logs.create_log_stream(logGroupName=group, logStreamName=log_stream)

    iterator = _oldest_iterator(kinesis, stream_name)

    filter_name = "all-events"
    _subscribe(logs, group, filter_name, stream_arn, role_arn)
    ctx.on_cleanup(_teardown(
        lambda: logs.delete_subscription_filter(logGroupName=group, filterName=filter_name),
        "ResourceNotFoundException"))

    stamp = int(time.time() * 1000)
    repeated = f"order {ctx.unique_name('dup-')} accepted"
    other = f"order {ctx.unique_name('one-')} shipped"
    put = logs.put_log_events(
        logGroupName=group, logStreamName=log_stream,
        logEvents=[
            {"timestamp": stamp, "message": repeated},
            {"timestamp": stamp, "message": repeated},
            {"timestamp": stamp, "message": other},
        ],
    )
    assert "rejectedLogEventsInfo" not in put, f"events were rejected: {put['rejectedLogEventsInfo']!r}"

    envelopes = _envelopes(kinesis, iterator, 3)
    delivered = [ev for env in envelopes for ev in env["logEvents"]]
    for env in envelopes:
        assert env["logGroup"] == group and env["logStream"] == log_stream, (
            f"envelope names group/stream {env['logGroup']!r}/{env['logStream']!r}"
        )
        assert env["subscriptionFilters"] == [filter_name], (
            f"envelope names filters {env['subscriptionFilters']!r}, expected [{filter_name!r}]"
        )

    copies = [ev for ev in delivered if ev["message"] == repeated]
    singles = [ev for ev in delivered if ev["message"] == other]
    assert len(copies) == 2, f"the repeated event arrived {len(copies)} time(s), expected 2"
    assert len(singles) == 1, f"the single event arrived {len(singles)} time(s), expected 1"
    assert len(delivered) == 3, f"{len(delivered)} log events delivered, expected 3"
    assert all(ev["timestamp"] == stamp for ev in delivered), (
        f"delivered timestamps {[ev['timestamp'] for ev in delivered]!r}, expected all {stamp}"
    )
    ids = [ev["id"] for ev in delivered]
    assert all(isinstance(i, str) and i for i in ids), f"a delivered id is empty or not a string: {ids!r}"
    assert copies[0]["id"] != copies[1]["id"], "the two identical events share one id"
    assert len(set(ids)) == 3, f"{len(set(ids))} distinct ids among 3 delivered events"

    reported = _filtered_ids(logs, group, log_stream, 3)
    assert sorted(reported) == sorted(ids), (
        f"FilterLogEvents reports {len(reported)} eventIds that differ from the {len(ids)} "
        f"delivered ids ({len(set(reported) & set(ids))} in common)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
