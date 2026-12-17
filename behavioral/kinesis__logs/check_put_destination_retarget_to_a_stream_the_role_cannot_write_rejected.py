"""put-destination-retarget-to-a-stream-the-role-cannot-write-rejected."""
from __future__ import annotations

import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-destination-retarget-to-a-stream-the-role-cannot-write-rejected"
GROUP = "subscription-destination"
SERVICES = ["kinesis", "logs"]

_TAG = {"sim2real": CHECK}
_NO_TEST_MESSAGE = (
    "Could not deliver test message to specified destination. Check if the destination is valid."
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


def _refused(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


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


def _grant(iam, role: str, streams: list) -> None:
    iam.put_role_policy(RoleName=role, PolicyName="put-record", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "kinesis:PutRecord", "Resource": streams}]}))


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


def _await_lines(kinesis, stream: str, group: str, want: list, budget_s: float = 120.0) -> list:
    """Log lines of ``group`` read from the single shard until every line in ``want`` arrived."""
    shard = kinesis.list_shards(StreamName=stream)["Shards"][0]["ShardId"]
    it = kinesis.get_shard_iterator(StreamName=stream, ShardId=shard,
                                    ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
    seen = []
    deadline = time.monotonic() + budget_s
    while True:
        batch = kinesis.get_records(ShardIterator=it, Limit=1000)
        it = batch["NextShardIterator"]
        for rec in batch["Records"]:
            env = json.loads(gzip.decompress(rec["Data"]))
            if env.get("messageType") == "DATA_MESSAGE" and env.get("logGroup") == group:
                seen.extend(e["message"] for e in env["logEvents"])
        if set(want) <= set(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{stream} holds {seen!r} after {budget_s}s, expected {want!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Re-putting a destination onto a stream its role may not write is refused, leaving the old
    target, the access policy and delivery to the first stream intact; once the role may write the
    second stream, the identical call succeeds.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_PutDestination.html
    """
    logs = ctx.client("logs")
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    stem = ctx.unique_name("sim2real-xsvc-rtr-")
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
    _grant(iam, role, [first_arn])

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
        "Effect": "Allow", "Principal": {"AWS": ctx.account},
        "Action": "logs:PutSubscriptionFilter", "Resource": dest_arn}]}
    logs.put_destination_policy(destinationName=dest, accessPolicy=json.dumps(access))

    def retarget():
        return logs.put_destination(destinationName=dest, targetArn=second_arn, roleArn=role_arn)

    got = _refused(retarget)
    assert got == ("InvalidParameterException", _NO_TEST_MESSAGE), (
        f"re-putting onto a stream the role may not write answered {got!r}")
    kept = _own_destination(logs, dest)
    assert (kept["arn"], kept["targetArn"], kept["roleArn"]) == (dest_arn, first_arn, role_arn), (
        f"after the refusal the destination's arn kept={kept['arn'] == dest_arn}, "
        f"target kept={kept['targetArn'] == first_arn}, role kept={kept['roleArn'] == role_arn}")
    assert json.loads(kept.get("accessPolicy") or "null") == access, (
        f"the access policy after the refusal reads {kept.get('accessPolicy')!r}")

    logs.put_subscription_filter(logGroupName=group, filterName=filt, filterPattern="",
                                 destinationArn=dest_arn)
    ctx.on_cleanup(_teardown(lambda: logs.delete_subscription_filter(logGroupName=group, filterName=filt),
                             "ResourceNotFoundException"))
    lines = [f"still on the first stream {i} {stem}" for i in range(2)]
    now = int(time.time() * 1000)
    logs.put_log_events(logGroupName=group, logStreamName="app",
                        logEvents=[{"timestamp": now + i, "message": m} for i, m in enumerate(lines)])
    seen = _await_lines(kinesis, f"{stem}-one", group, lines)
    assert sorted(seen) == sorted(lines), f"the first stream holds {seen!r}, sent {lines!r}"

    _grant(iam, role, [first_arn, second_arn])
    moved = _with_backoff(retarget, "InvalidParameterException")["destination"]
    assert (moved["arn"], moved["targetArn"]) == (dest_arn, second_arn), (
        f"the permitted re-put answered arn matches={moved['arn'] == dest_arn}, "
        f"target is the second stream={moved['targetArn'] == second_arn}")
    assert _own_destination(logs, dest)["targetArn"] == second_arn, (
        "DescribeDestinations does not name the second stream after the permitted re-put")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
