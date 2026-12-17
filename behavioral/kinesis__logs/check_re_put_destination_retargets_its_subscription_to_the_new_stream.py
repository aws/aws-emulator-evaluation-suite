"""re-put-destination-retargets-its-subscription-to-the-new-stream."""
from __future__ import annotations

import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "re-put-destination-retargets-its-subscription-to-the-new-stream"
GROUP = "destination-delivery"
SERVICES = ["kinesis", "logs"]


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


def _make_stream(ctx, kinesis) -> tuple:
    """A one-shard stream, ACTIVE, deleted (and waited gone) at cleanup: ``(name, arn)``."""
    name = ctx.unique_name("sim2real-xsvc-retgt-")
    kinesis.create_stream(StreamName=name, ShardCount=1,
                          StreamModeDetails={"StreamMode": "PROVISIONED"})

    def drop() -> None:
        kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
        kinesis.get_waiter("stream_not_exists").wait(
            StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    ctx.on_cleanup(_teardown(drop, "ResourceNotFoundException"))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    arn = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamARN"]
    return name, arn


def _put(logs, name: str, stream_arn: str, role_arn: str) -> dict:
    """PutDestination, retried while the role's grant on the stream propagates."""
    delay = 2.0
    for attempt in range(10):
        try:
            return logs.put_destination(destinationName=name, targetArn=stream_arn,
                                        roleArn=role_arn, tags={"sim2real": CHECK})["destination"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.6, 15.0)
    raise AssertionError("PutDestination was never attempted")


def _cursor(kinesis, stream: str, kind: str) -> str:
    shard = kinesis.list_shards(StreamName=stream)["Shards"][0]["ShardId"]
    return kinesis.get_shard_iterator(StreamName=stream, ShardId=shard,
                                      ShardIteratorType=kind)["ShardIterator"]


class _Reader:
    """Follows one shard and keeps the log lines of every DATA_MESSAGE it decodes."""

    def __init__(self, kinesis, stream: str, kind: str):
        self.kinesis = kinesis
        self.it = _cursor(kinesis, stream, kind)
        self.lines: list = []
        self.caught_up = False

    def poll(self) -> list:
        page = self.kinesis.get_records(ShardIterator=self.it, Limit=100)
        self.it = page["NextShardIterator"]
        self.caught_up = not page["Records"] and page.get("MillisBehindLatest") == 0
        for rec in page["Records"]:
            body = json.loads(gzip.decompress(rec["Data"]))
            if body["messageType"] == "DATA_MESSAGE":
                self.lines.extend(e["message"] for e in body["logEvents"])
        return self.lines


def _drain(kinesis, stream: str) -> list:
    """Every log line on the shard, read afresh from TRIM_HORIZON until caught up with its tip."""
    reader = _Reader(kinesis, stream, "TRIM_HORIZON")
    for _ in range(30):
        lines = reader.poll()
        if reader.caught_up:
            return lines
        time.sleep(1)
    raise AssertionError(f"a fresh read of {stream!r} never caught up with the shard's tip")


def _until(reader: _Reader, want: list, budget_s: float = 150.0) -> float:
    """Seconds until ``reader`` holds exactly the lines ``want``; raises past the budget."""
    start = time.monotonic()
    while sorted(reader.poll()) != sorted(want):
        if len(reader.lines) > len(want) or time.monotonic() - start > budget_s:
            raise AssertionError(f"the stream holds {reader.lines!r}, expected {want!r}")
        time.sleep(1)
    return time.monotonic() - start


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """PutDestination on an existing name updates it in place: the ARN and access policy stay, and
    a subscription already on that destination sends later events to the new stream, not the old one.
    """
    logs = ctx.client("logs")
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-xsvc-retgt-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "logs.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    first, first_arn = _make_stream(ctx, kinesis)
    second, second_arn = _make_stream(ctx, kinesis)
    iam.put_role_policy(RoleName=role, PolicyName="streams", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "kinesis:PutRecord",
            "Resource": [first_arn, second_arn]}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="streams"), "NoSuchEntity"))

    group = ctx.unique_name("sim2real-xsvc-retgt-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="app")

    name = ctx.unique_name("sim2real-xsvc-retgt-")
    dest = _put(logs, name, first_arn, role_arn)
    ctx.on_cleanup(_teardown(lambda: logs.delete_destination(destinationName=name),
                             "ResourceNotFoundException"))
    policy = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": ctx.account},
        "Action": "logs:PutSubscriptionFilter", "Resource": dest["arn"]}]})
    logs.put_destination_policy(destinationName=name, accessPolicy=policy)

    delay = 2.0
    for attempt in range(10):
        try:
            logs.put_subscription_filter(logGroupName=group, filterName="all", filterPattern="",
                                         destinationArn=dest["arn"])
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.6, 15.0)
    ctx.on_cleanup(_teardown(
        lambda: logs.delete_subscription_filter(logGroupName=group, filterName="all"),
        "ResourceNotFoundException"))

    old = _Reader(kinesis, first, "TRIM_HORIZON")
    before = ["before retarget 1", "before retarget 2"]
    now_ms = int(time.time() * 1000)
    logs.put_log_events(logGroupName=group, logStreamName="app", logEvents=[
        {"timestamp": now_ms + i, "message": m} for i, m in enumerate(before)])
    latency = _until(old, before)

    moved = _put(logs, name, second_arn, role_arn)
    assert (moved["arn"], moved["targetArn"]) == (dest["arn"], second_arn), (
        f"re-putting the destination returned arn match {moved['arn'] == dest['arn']!r} and "
        f"target {moved['targetArn'] == second_arn!r}, expected the same ARN on the second stream")
    pages = logs.get_paginator("describe_destinations").paginate(DestinationNamePrefix=name)
    listed = [d for page in pages for d in page["destinations"] if d["destinationName"] == name]
    assert [(d["targetArn"], json.loads(d["accessPolicy"])) for d in listed] == [
        (second_arn, json.loads(policy))], "DescribeDestinations does not show the one destination " \
        f"on the second stream with its policy kept: {len(listed)} listed"

    new = _Reader(kinesis, second, "TRIM_HORIZON")
    after = ["after retarget 1"]
    logs.put_log_events(logGroupName=group, logStreamName="app", logEvents=[
        {"timestamp": int(time.time() * 1000), "message": after[0]}])
    _until(new, after)

    # The old stream is held for three times the measured delivery latency, at least 10 s.
    deadline = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < deadline:
        old.poll()
        time.sleep(1)
    assert sorted(old.lines) == sorted(before), (
        f"the first stream holds {old.lines!r} after the retarget, expected only {before!r}")
    # A second, independent read of the whole old shard holds the same lines and nothing later.
    replay = _drain(kinesis, first)
    assert sorted(replay) == sorted(before), (
        f"a fresh read of the first stream holds {replay!r}, expected only {before!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
