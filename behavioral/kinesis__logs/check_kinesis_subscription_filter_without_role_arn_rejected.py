"""kinesis-subscription-filter-without-role-arn-rejected."""
from __future__ import annotations

import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-subscription-filter-without-role-arn-rejected"
GROUP = "subscription-delivery"
SERVICES = ["kinesis", "logs"]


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _stream_gone(kinesis, name: str) -> None:
    try:
        kinesis.delete_stream(StreamName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    kinesis.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _role_gone(iam, role: str, policy: str) -> None:
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _put_with_role(logs, group: str, name: str, stream_arn: str, role_arn: str) -> None:
    """The filter with its delivery role, retried (bounded, backed off) while the role propagates."""
    wait = 2.0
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
        time.sleep(wait)
        wait = min(wait * 1.6, 15.0)


def _filters(logs, group: str, prefix: str) -> list[dict]:
    out: list[dict] = []
    for page in logs.get_paginator("describe_subscription_filters").paginate(
        logGroupName=group, filterNamePrefix=prefix
    ):
        out.extend(page["subscriptionFilters"])
    return out


def _delivered(kinesis, iterator: str, line: str, budget_s: float = 150.0) -> dict:
    """The DATA_MESSAGE envelope carrying ``line``, read off the shard until it arrives."""
    deadline = time.monotonic() + budget_s
    while True:
        out = kinesis.get_records(ShardIterator=iterator, Limit=100)
        for rec in out["Records"]:
            env = json.loads(gzip.decompress(rec["Data"]))
            if any(ev["message"] == line for ev in env.get("logEvents", [])):
                return env
        if time.monotonic() > deadline:
            raise AssertionError(f"the line written after the filter was accepted never arrived in {budget_s}s")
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A same-account Kinesis subscription filter sent without roleArn is refused and stores no
    filter, while the identical call carrying a delivery role is accepted and delivers.
    """
    logs = ctx.client("logs")
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    tag = {"sim2real": CHECK}

    stream_name = ctx.unique_name("sim2real-xsvc-norole-")
    kinesis.create_stream(
        StreamName=stream_name, ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags=tag,
    )
    ctx.on_cleanup(lambda: _stream_gone(kinesis, stream_name))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream_name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    summary = kinesis.describe_stream_summary(StreamName=stream_name)["StreamDescriptionSummary"]
    assert summary["StreamStatus"] == "ACTIVE", f"stream status {summary['StreamStatus']!r}"
    stream_arn = summary["StreamARN"]

    role = ctx.unique_name("sim2real-xsvc-norole-")
    policy = "stream-put"
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "logs.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _role_gone(iam, role, policy))
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "kinesis:PutRecord", "Resource": stream_arn}],
    }))

    group = ctx.unique_name("/sim2real-xsvc/norole-")
    logs.create_log_group(logGroupName=group, tags=tag)
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    log_stream = "app"
    logs.create_log_stream(logGroupName=group, logStreamName=log_stream)
    filter_name = "to-stream"

    # Positive control: the role-carrying filter is accepted, then removed again.
    _put_with_role(logs, group, filter_name, stream_arn, role_arn)
    ctx.on_cleanup(_teardown(
        lambda: logs.delete_subscription_filter(logGroupName=group, filterName=filter_name),
        "ResourceNotFoundException"))
    assert [f["filterName"] for f in _filters(logs, group, filter_name)] == [filter_name], (
        "the accepted control filter is not listed on the log group"
    )
    logs.delete_subscription_filter(logGroupName=group, filterName=filter_name)
    assert _filters(logs, group, filter_name) == [], "the deleted control filter is still listed"

    got = _refusal(lambda: logs.put_subscription_filter(
        logGroupName=group, filterName=filter_name, filterPattern="",
        destinationArn=stream_arn,
    ))
    assert got == (
        "InvalidParameterException",
        "destinationArn for vendor kinesis cannot be used without roleArn",
    ),f"a Kinesis filter without roleArn was answered {got!r}"
    assert _filters(logs, group, filter_name) == [], "the refused filter was stored on the log group"

    _put_with_role(logs, group, filter_name, stream_arn, role_arn)
    stored = _filters(logs, group, filter_name)
    assert len(stored) == 1 and stored[0]["roleArn"] == role_arn, (
        f"after the identical call with roleArn, the group lists {len(stored)} filter(s); "
        f"roleArn matches: {bool(stored) and stored[0].get('roleArn') == role_arn}"
    )
    assert stored[0]["destinationArn"] == stream_arn, "the stored filter names another destination"

    iterator = _oldest_iterator(kinesis, stream_name)
    line = f"after-restore {ctx.unique_name('line-')}"
    logs.put_log_events(logGroupName=group, logStreamName=log_stream,
                        logEvents=[{"timestamp": int(time.time() * 1000), "message": line}])
    env = _delivered(kinesis, iterator, line)
    assert env["subscriptionFilters"] == [filter_name], (
        f"the delivered envelope names filters {env['subscriptionFilters']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
