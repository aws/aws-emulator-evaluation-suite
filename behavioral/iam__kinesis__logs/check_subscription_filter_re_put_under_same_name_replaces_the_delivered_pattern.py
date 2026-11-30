"""subscription-filter-re-put-under-same-name-replaces-the-delivered-pattern."""
from __future__ import annotations

import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subscription-filter-re-put-under-same-name-replaces-the-delivered-pattern"
GROUP = "subscription-filter-update"
SERVICES = ["iam", "kinesis", "logs"]

_TAG = {"Key": "sim2real", "Value": "subscription-filter-re-put"}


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


def _drop_stream(kinesis, name: str) -> None:
    kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=False)
    kinesis.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _subscribe(logs, group, name, pattern, stream_arn, role_arn) -> None:
    """PutSubscriptionFilter, retried while the new role is still propagating to CloudWatch Logs."""
    for attempt in range(10):
        try:
            logs.put_subscription_filter(
                logGroupName=group, filterName=name, filterPattern=pattern,
                destinationArn=stream_arn, roleArn=role_arn,
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))


class _Shard:
    """Reads the single shard from its start, yielding decoded DATA_MESSAGE envelopes."""

    def __init__(self, kinesis, stream: str):
        self._k = kinesis
        shard = kinesis.list_shards(StreamName=stream)["Shards"][0]["ShardId"]
        self._it = kinesis.get_shard_iterator(
            StreamName=stream, ShardId=shard, ShardIteratorType="TRIM_HORIZON"
        )["ShardIterator"]

    def read(self) -> list[dict]:
        out = self._k.get_records(ShardIterator=self._it, Limit=100)
        self._it = out["NextShardIterator"]
        envelopes = [json.loads(gzip.decompress(r["Data"])) for r in out["Records"]]
        return [e for e in envelopes if e.get("messageType") == "DATA_MESSAGE"]


def _send(logs, group: str, stream: str, *lines: str) -> None:
    now = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group, logStreamName=stream,
        logEvents=[{"timestamp": now + i, "message": m} for i, m in enumerate(lines)],
    )


def _collect_until(shard: _Shard, wanted: str, seen: list[str], budget_s: float = 90) -> bool:
    """Read envelope messages into ``seen`` until ``wanted`` is among them; False on timeout."""
    deadline = time.monotonic() + budget_s
    while wanted not in seen:
        if time.monotonic() > deadline:
            return False
        for env in shard.read():
            seen.extend(e["message"] for e in env["logEvents"])
        time.sleep(3)
    return True


def _hold(shard: _Shard, seen: list[str], latency_s: float) -> None:
    """Keep reading for max(10 s, 3 x the measured delivery latency) so a late record is seen."""
    deadline = time.monotonic() + max(10.0, 3 * latency_s)
    while time.monotonic() < deadline:
        for env in shard.read():
            seen.extend(e["message"] for e in env["logEvents"])
        time.sleep(3)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutSubscriptionFilter under an existing filter name replaces that filter's pattern: the group
    keeps one filter, and the stream receives events matching the new pattern and none of the old.
    """
    iam = ctx.client("iam")
    kinesis = ctx.client("kinesis")
    logs = ctx.client("logs")

    stream = ctx.unique_name("sim2real-reput-")
    role = ctx.unique_name("sim2real-reput-role-")
    group = ctx.unique_name("sim2real-reput-grp-")
    filter_name = "switching-filter"

    role_arn = iam.create_role(
        RoleName=role, Tags=[_TAG],
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "logs.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))

    kinesis.create_stream(
        StreamName=stream, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={_TAG["Key"]: _TAG["Value"]},
    )
    ctx.on_cleanup(_teardown(lambda: _drop_stream(kinesis, stream), "ResourceNotFoundException"))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    stream_arn = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"][
        "StreamARN"
    ]
    iam.put_role_policy(
        RoleName=role, PolicyName="deliver",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "kinesis:PutRecord",
                           "Resource": stream_arn}],
        }),
    )

    logs.create_log_group(logGroupName=group, tags={_TAG["Key"]: _TAG["Value"]})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="app")

    _subscribe(logs, group, filter_name, "ALPHA", stream_arn, role_arn)
    ctx.on_cleanup(_teardown(
        lambda: logs.delete_subscription_filter(logGroupName=group, filterName=filter_name),
        "ResourceNotFoundException",
    ))
    shard = _Shard(kinesis, stream)

    seen: list[str] = []
    start = time.monotonic()
    _send(logs, group, "app", "ALPHA one", "BETA one")
    assert _collect_until(shard, "ALPHA one", seen), f"ALPHA one never arrived; got {seen!r}"
    _hold(shard, seen, time.monotonic() - start)
    assert "BETA one" not in seen, f"the ALPHA filter delivered a BETA line: {seen!r}"

    _subscribe(logs, group, filter_name, "BETA", stream_arn, role_arn)
    filters = logs.describe_subscription_filters(logGroupName=group)["subscriptionFilters"]
    assert [(f["filterName"], f["filterPattern"]) for f in filters] == [(filter_name, "BETA")], (
        f"after the re-put the group lists {[(f['filterName'], f['filterPattern']) for f in filters]!r}"
    )

    # Each round is a fresh pair; the replacement has taken effect once a BETA line arrives.
    took_effect = False
    for rnd in range(1, 4):
        _send(logs, group, "app", f"ALPHA round{rnd}", f"BETA round{rnd}")
        took_effect = _collect_until(shard, f"BETA round{rnd}", seen, budget_s=45)
        if took_effect:
            break
    assert took_effect, f"no BETA line arrived after the re-put; delivered {seen!r}"

    start = time.monotonic()
    _send(logs, group, "app", "ALPHA final", "BETA final")
    assert _collect_until(shard, "BETA final", seen), f"BETA final never arrived; got {seen!r}"
    _hold(shard, seen, time.monotonic() - start)
    assert "ALPHA final" not in seen, (
        f"the replaced ALPHA pattern still delivered after the re-put took effect: {seen!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
