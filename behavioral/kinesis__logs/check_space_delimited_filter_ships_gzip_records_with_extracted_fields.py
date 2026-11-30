"""space-delimited-filter-ships-gzip-records-with-extracted-fields."""
from __future__ import annotations

import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "space-delimited-filter-ships-gzip-records-with-extracted-fields"
GROUP = "subscription-delivery"
SERVICES = ["kinesis", "logs"]

_PATTERN = "[client, verb, path, status=404, size]"
_LINES = [
    "192.0.2.10 GET /index.html 200 512",
    "192.0.2.11 GET /missing.png 404 0",
    "198.51.100.7 POST /api/orders 404 31",
    "203.0.113.5 GET /health 200 2",
]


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


def _wait_stream(kinesis, name: str, *, gone: bool) -> None:
    """Poll the stream until it is ACTIVE, or until it no longer exists."""
    deadline = time.monotonic() + 180
    while True:
        try:
            status = kinesis.describe_stream_summary(StreamName=name)[
                "StreamDescriptionSummary"]["StreamStatus"]
        except ClientError as exc:
            if gone and exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not gone and status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"stream {name} still {status!r} after 180 s")
        time.sleep(3)


def _trim_horizon(kinesis, name: str) -> str:
    """A TRIM_HORIZON iterator on the stream's one shard, polled while the new stream propagates."""
    delay = 1.0
    for attempt in range(10):
        try:
            shard = kinesis.list_shards(StreamName=name)["Shards"][0]["ShardId"]
            return kinesis.get_shard_iterator(StreamName=name, ShardId=shard,
                                              ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.6, 10.0)


def _delete_stream(kinesis, name: str) -> None:
    kinesis.delete_stream(StreamName=name)
    _wait_stream(kinesis, name, gone=True)


def _subscribe_with_retry(logs, **kwargs) -> None:
    """PutSubscriptionFilter, retried while the new role is not yet usable by CloudWatch Logs."""
    delay = 2.0
    for attempt in range(10):
        try:
            logs.put_subscription_filter(**kwargs)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.6, 15.0)


def _drain(kinesis, iterator: str):
    """Every record readable from ``iterator`` now, and the iterator to continue from."""
    out = []
    while iterator:
        page = kinesis.get_records(ShardIterator=iterator, Limit=100)
        out.extend(page["Records"])
        iterator = page.get("NextShardIterator")
        if not page["Records"] and page.get("MillisBehindLatest", 0) == 0:
            break
    return out, iterator


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """A space-delimited subscription filter ships only the matching lines to Kinesis, as
    gzip-compressed JSON records whose events carry the pattern's named fields.
    """
    logs = ctx.client("logs")
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-xsvc-cwlk-")
    stream = ctx.unique_name("sim2real-xsvc-cwlk-")
    group = ctx.unique_name("/sim2real-xsvc/cwlk-")
    log_stream = "web-01"
    filter_name = ctx.unique_name("sim2real-xsvc-notfound-")

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "logs.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    kinesis.create_stream(StreamName=stream, ShardCount=1,
                          StreamModeDetails={"StreamMode": "PROVISIONED"})
    ctx.on_cleanup(_teardown(lambda: _delete_stream(kinesis, stream), "ResourceNotFoundException"))
    _wait_stream(kinesis, stream, gone=False)
    stream_arn = kinesis.describe_stream_summary(StreamName=stream)[
        "StreamDescriptionSummary"]["StreamARN"]

    iam.put_role_policy(RoleName=role, PolicyName="put-record", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "kinesis:PutRecord", "Resource": stream_arn}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="put-record"), "NoSuchEntity"))

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=log_stream)

    iterator = _trim_horizon(kinesis, stream)

    _subscribe_with_retry(logs, logGroupName=group, filterName=filter_name,
                          filterPattern=_PATTERN, destinationArn=stream_arn, roleArn=role_arn)
    ctx.on_cleanup(_teardown(
        lambda: logs.delete_subscription_filter(logGroupName=group, filterName=filter_name),
        "ResourceNotFoundException"))

    now_ms = int(time.time() * 1000)
    logs.put_log_events(logGroupName=group, logStreamName=log_stream, logEvents=[
        {"timestamp": now_ms + i, "message": line} for i, line in enumerate(_LINES)])

    want = sorted(line for line in _LINES if line.split()[3] == "404")
    data_messages = []
    raw_heads = set()
    deadline = time.monotonic() + 150
    while sum(len(m["logEvents"]) for m in data_messages) < len(want):
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{len(data_messages)} DATA_MESSAGE record(s) reached the stream within 150 s, "
                f"short of the {len(want)} matching events")
        time.sleep(3)
        records, iterator = _drain(kinesis, iterator)
        for rec in records:
            raw_heads.add(rec["Data"][:2])
            envelope = json.loads(gzip.decompress(rec["Data"]))
            if envelope.get("messageType") == "DATA_MESSAGE":
                data_messages.append(envelope)

    assert raw_heads == {b"\x1f\x8b"}, f"record payloads did not all start with the gzip magic: {raw_heads!r}"
    envelope = data_messages[0]
    assert envelope["logGroup"] == group, f"envelope logGroup {envelope['logGroup']!r}, expected {group!r}"
    assert envelope["logStream"] == log_stream, (
        f"envelope logStream {envelope['logStream']!r}, expected {log_stream!r}")
    assert envelope["owner"] == ctx.account, "envelope owner is not the log group's account"
    assert envelope["subscriptionFilters"] == [filter_name], (
        f"envelope subscriptionFilters {envelope['subscriptionFilters']!r}, expected [{filter_name!r}]")

    events = [e for m in data_messages for e in m["logEvents"]]
    got = sorted(e["message"] for e in events)
    assert got == want, f"delivered lines {got!r}, expected only the status-404 lines {want!r}"
    for event in events:
        client, verb, path, status, size = event["message"].split()
        expected = {"client": client, "verb": verb, "path": path, "status": status, "size": size}
        assert event.get("extractedFields") == expected, (
            f"event {event['message']!r} carried extractedFields {event.get('extractedFields')!r}, "
            f"expected {expected!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
