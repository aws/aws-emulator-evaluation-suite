"""put-destination-retarget-keeps-access-policy-and-moves-delivery."""
from __future__ import annotations

import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-destination-retarget-keeps-access-policy-and-moves-delivery"
GROUP = "subscription-destination"
SERVICES = ["kinesis", "logs"]

_TAG = {"sim2real": CHECK}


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


def _with_backoff(fn, code: str, attempts: int = 10):
    """Call ``fn`` until it stops raising ``code`` (IAM propagation), at most ``attempts`` times."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _drop_role(iam, role: str, policy: str) -> None:
    for undo in (lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy),
                 lambda: iam.delete_role(RoleName=role)):
        _teardown(undo, "NoSuchEntity")()


def _own_destination(logs, name: str) -> dict:
    found = []
    for page in logs.get_paginator("describe_destinations").paginate(DestinationNamePrefix=name):
        found.extend(d for d in page["destinations"] if d["destinationName"] == name)
    assert len(found) == 1, f"DescribeDestinations lists {len(found)} destination(s) named {name!r}"
    return found[0]


def _new_stream(ctx, kinesis, name: str) -> str:
    kinesis.create_stream(StreamName=name, ShardCount=1, Tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: kinesis.delete_stream(StreamName=name),
                             "ResourceNotFoundException"))
    kinesis.get_waiter("stream_exists").wait(StreamName=name,
                                             WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamARN"]


def _reader(kinesis, stream: str, group: str):
    """A callable returning the log lines of ``group`` that reached ``stream`` since its last call."""
    shard = kinesis.list_shards(StreamName=stream)["Shards"][0]["ShardId"]
    state = {"it": kinesis.get_shard_iterator(StreamName=stream, ShardId=shard,
                                              ShardIteratorType="TRIM_HORIZON")["ShardIterator"]}

    def read() -> list:
        batch = kinesis.get_records(ShardIterator=state["it"], Limit=1000)
        state["it"] = batch["NextShardIterator"]
        lines = []
        for rec in batch["Records"]:
            env = json.loads(gzip.decompress(rec["Data"]))
            if env.get("messageType") == "DATA_MESSAGE" and env.get("logGroup") == group:
                lines.extend(e["message"] for e in env["logEvents"])
        return lines

    return read


def _send(logs, group: str, lines: list) -> None:
    now = int(time.time() * 1000)
    logs.put_log_events(logGroupName=group, logStreamName="app",
                        logEvents=[{"timestamp": now + i, "message": m} for i, m in enumerate(lines)])


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """PutDestination on an existing destination with a new Kinesis target neither clears nor
    replaces its access policy, keeps its ARN, and moves the subscribed group's delivery onto the
    new stream, with every line landing on exactly one of the two streams.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_PutDestination.html
    """
    logs = ctx.client("logs")
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    stem = ctx.unique_name("sim2real-xsvc-rtg-")
    first_arn = _new_stream(ctx, kinesis, f"{stem}-one")
    second_arn = _new_stream(ctx, kinesis, f"{stem}-two")
    group, dest, filt = f"{stem}-lg", f"{stem}-dest", f"{stem}-filter"

    role = f"{stem}-cwl"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "logs.amazonaws.com"}, "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role, "put-record"))
    iam.put_role_policy(RoleName=role, PolicyName="put-record", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "kinesis:PutRecord", "Resource": [first_arn, second_arn]}]}))

    logs.create_log_group(logGroupName=group, tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="app")

    dest_arn = _with_backoff(lambda: logs.put_destination(
        destinationName=dest, targetArn=first_arn, roleArn=role_arn, tags=_TAG),
        "InvalidParameterException")["destination"]["arn"]
    ctx.on_cleanup(_teardown(lambda: logs.delete_destination(destinationName=dest),
                             "ResourceNotFoundException"))
    access = {"Version": "2012-10-17", "Statement": [{
        "Sid": "OwnAccountSubscribes", "Effect": "Allow", "Principal": {"AWS": ctx.account},
        "Action": "logs:PutSubscriptionFilter", "Resource": dest_arn}]}
    logs.put_destination_policy(destinationName=dest, accessPolicy=json.dumps(access))

    logs.put_subscription_filter(logGroupName=group, filterName=filt, filterPattern="",
                                 destinationArn=dest_arn)
    ctx.on_cleanup(_teardown(lambda: logs.delete_subscription_filter(logGroupName=group, filterName=filt),
                             "ResourceNotFoundException"))

    first, second = _reader(kinesis, f"{stem}-one", group), _reader(kinesis, f"{stem}-two", group)
    on_first, on_second = [], []
    before = [f"before retarget {i} {stem}" for i in range(2)]
    _send(logs, group, before)
    deadline = time.monotonic() + 120
    while True:
        on_first += first()
        if set(before) <= set(on_first):
            break
        assert time.monotonic() < deadline, f"the first stream holds {on_first!r}, sent {before!r}"
        time.sleep(2)

    moved = logs.put_destination(destinationName=dest, targetArn=second_arn, roleArn=role_arn)["destination"]
    assert (moved["arn"], moved["targetArn"]) == (dest_arn, second_arn), (
        f"the re-put destination answered arn matches={moved['arn'] == dest_arn}, "
        f"target is the second stream={moved['targetArn'] == second_arn}")
    stored = _own_destination(logs, dest)
    assert stored["targetArn"] == second_arn, "DescribeDestinations still names the first stream"
    assert json.loads(stored.get("accessPolicy") or "null") == access, (
        f"the access policy after the re-put reads {stored.get('accessPolicy')!r}")

    # The new target is taken up eventually: one line every few seconds until the second stream
    # carries one, then every line sent must surface on exactly one of the two streams.
    after = []
    deadline = time.monotonic() + 180
    while True:
        on_first += first()
        on_second += second()
        if on_second:
            break
        assert time.monotonic() < deadline, (
            f"no line reached the second stream; {len(after)} sent, the first stream holds {on_first!r}")
        if len(after) < 20 and len(after) <= (180 - (deadline - time.monotonic())) / 10:
            after.append(f"after retarget {len(after)} {stem}")
            _send(logs, group, after[-1:])
        time.sleep(5)  # poll-interval: two shard reads per round keep the check within its call budget
    deadline = time.monotonic() + 120
    while not set(after) <= set(on_first) | set(on_second):
        assert time.monotonic() < deadline, (
            f"lines sent after the re-put went missing: {sorted(set(after) - set(on_first) - set(on_second))!r}")
        on_first += first()
        on_second += second()
        if set(after) <= set(on_first) | set(on_second):
            break
        time.sleep(2)
    assert set(on_second) <= set(after), f"the second stream carries lines sent before the re-put: {on_second!r}"
    assert not set(on_first) & set(on_second), (
        f"lines delivered to both streams: {sorted(set(on_first) & set(on_second))!r}")
    assert set(before) <= set(on_first), f"the first stream lost its earlier lines: {on_first!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
