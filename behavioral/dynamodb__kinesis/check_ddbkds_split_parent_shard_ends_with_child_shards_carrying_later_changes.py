"""ddbkds-split-parent-shard-ends-with-child-shards-carrying-later-changes."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ddbkds-split-parent-shard-ends-with-child-shards-carrying-later-changes"
GROUP = "kinesis-streaming-destination"
SERVICES = ["dynamodb", "kinesis"]

_BEFORE = {"wren-1", "wren-2", "wren-3"}
_AFTER = {"lark-1", "lark-2", "lark-3", "lark-4"}
_MID_HASH = str(2**127)


def _budget_s(ctx, cap_s: float) -> float:
    """At most cap_s, and 10 s inside what the runner still allows, so a wait fails on its own."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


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


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


def _stream_active(ctx, kin, name: str) -> str:
    deadline = time.monotonic() + _budget_s(ctx, 180)
    while True:
        desc = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if desc["StreamStatus"] == "ACTIVE":
            return desc["StreamARN"]
        assert time.monotonic() < deadline, f"stream stayed {desc['StreamStatus']!r}"
        time.sleep(2)


def _destination_active(ctx, ddb, table: str, arn: str) -> None:
    deadline = time.monotonic() + _budget_s(ctx, 300)
    while True:
        dests = ddb.describe_kinesis_streaming_destination(TableName=table)[
            "KinesisDataStreamDestinations"]
        status = [d["DestinationStatus"] for d in dests if d["StreamArn"] == arn]
        if status == ["ACTIVE"]:
            return
        assert time.monotonic() < deadline, f"the destination's statuses stayed {status!r}"
        time.sleep(2)


def _keys_of(records: list) -> list:
    """The partition-key values of the DynamoDB change records in a GetRecords batch."""
    keys = []
    for rec in records:
        body = json.loads(rec["Data"])
        keys.append(body["dynamodb"]["Keys"]["pk"]["S"])
    return keys


def _read_open_shard(ctx, kin, arn: str, shard_id: str, want: set, seen: set) -> None:
    """Follows one shard from TRIM_HORIZON, adding keys to ``seen`` until ``want`` is covered."""
    it = kin.get_shard_iterator(
        StreamARN=arn, ShardId=shard_id, ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
    deadline = time.monotonic() + _budget_s(ctx, 120)
    while not want <= seen:
        out = kin.get_records(StreamARN=arn, ShardIterator=it, Limit=100)
        seen.update(_keys_of(out["Records"]))
        it = out["NextShardIterator"]
        if want <= seen:
            return
        assert time.monotonic() < deadline, (
            f"shard read saw {sorted(seen)!r}; still missing {sorted(want - seen)!r}"
        )
        time.sleep(1)


def _read_children(ctx, kin, arn: str, shard_ids: list) -> set:
    """Follows every child shard from TRIM_HORIZON until the later changes have all arrived."""
    iters = {
        sid: kin.get_shard_iterator(
            StreamARN=arn, ShardId=sid, ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
        for sid in shard_ids
    }
    seen: set = set()
    deadline = time.monotonic() + _budget_s(ctx, 120)
    while True:
        for sid in shard_ids:
            out = kin.get_records(StreamARN=arn, ShardIterator=iters[sid], Limit=100)
            seen.update(_keys_of(out["Records"]))
            iters[sid] = out["NextShardIterator"]
        if _AFTER <= seen:
            return seen
        assert time.monotonic() < deadline, (
            f"the child shards carried {sorted(seen)!r}; missing {sorted(_AFTER - seen)!r}"
        )
        time.sleep(2)


def _drain_closed_shard(ctx, kin, arn: str, shard_id: str) -> tuple[list, list]:
    """Reads a closed shard to its end: (keys it held, ChildShards of the final batch)."""
    it = kin.get_shard_iterator(
        StreamARN=arn, ShardId=shard_id, ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
    keys: list = []
    deadline = time.monotonic() + _budget_s(ctx, 120)
    while True:
        out = kin.get_records(StreamARN=arn, ShardIterator=it, Limit=100)
        keys.extend(_keys_of(out["Records"]))
        it = out.get("NextShardIterator")
        if it is None:
            return keys, out.get("ChildShards")
        assert time.monotonic() < deadline, (
            f"the closed shard kept answering an iterator; read {keys!r} so far"
        )
        time.sleep(1)


def _all_shards(kin, arn: str) -> list:
    shards, token = [], None
    while True:
        page = kin.list_shards(NextToken=token) if token else kin.list_shards(StreamARN=arn)
        shards.extend(page["Shards"])
        token = page.get("NextToken")
        if not token:
            return shards


def _split_settled(ctx, kin, stream: str, arn: str, parent: str) -> tuple[list, dict]:
    """Polls until the stream is ACTIVE again and ListShards names two children of ``parent``."""
    deadline = time.monotonic() + _budget_s(ctx, 180)
    while True:
        status = kin.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"][
            "StreamStatus"]
        shards = _all_shards(kin, arn)
        children = {
            s["ShardId"]: s["HashKeyRange"] for s in shards if s.get("ParentShardId") == parent}
        if status == "ACTIVE" and len(children) == 2:
            return shards, children
        assert time.monotonic() < deadline, (
            f"after the split the stream is {status!r} with {len(children)} child shard(s)"
        )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A table streaming to a one-shard stream keeps delivering across a shard split: the parent,
    read to its end, holds the earlier changes and ends with ChildShards naming both children, and
    every change written after that end arrives on the children.

    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_GetRecords.html
    """
    ddb = ctx.client("dynamodb")
    kin = ctx.client("kinesis")
    tok = ctx.unique_name("sim2real-xsvc-ddbsplit-")
    table, stream = f"{tok}-t", f"{tok}-s"

    kin.create_stream(StreamName=stream, ShardCount=1,
                      StreamModeDetails={"StreamMode": "PROVISIONED"},
                      Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: kin.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
        "ResourceNotFoundException"))
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))

    arn = _stream_active(ctx, kin, stream)
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    ddb.enable_kinesis_streaming_destination(TableName=table, StreamArn=arn)
    _destination_active(ctx, ddb, table, arn)

    for key in sorted(_BEFORE):
        ddb.put_item(TableName=table, Item={"pk": {"S": key}, "phase": {"S": "before"}})
    (parent,) = [s["ShardId"] for s in _all_shards(kin, arn)]
    early: set = set()
    _read_open_shard(ctx, kin, arn, parent, _BEFORE, early)

    kin.split_shard(StreamARN=arn, ShardToSplit=parent, NewStartingHashKey=_MID_HASH)
    shards, children = _split_settled(ctx, kin, stream, arn, parent)
    closed = [s for s in shards if s["ShardId"] == parent]
    assert closed and "EndingSequenceNumber" in closed[0]["SequenceNumberRange"], (
        f"the split shard is not closed in ListShards: {closed!r}"
    )

    parent_keys, child_shards = _drain_closed_shard(ctx, kin, arn, parent)
    assert set(parent_keys) == _BEFORE, (
        f"the closed parent shard held {sorted(set(parent_keys))!r}; expected only {sorted(_BEFORE)!r}"
    )
    assert child_shards is not None, "the batch that ended the closed shard carried no ChildShards"
    reported = {c["ShardId"]: (c["ParentShards"], c["HashKeyRange"]) for c in child_shards}
    expected = {sid: ([parent], rng) for sid, rng in children.items()}
    assert reported == expected, (
        f"ChildShards at the parent's end were {reported!r}; ListShards gives {expected!r}"
    )

    for key in sorted(_AFTER):
        ddb.put_item(TableName=table, Item={"pk": {"S": key}, "phase": {"S": "after"}})
    late = _read_children(ctx, kin, arn, sorted(children))
    assert late == _AFTER, (
        f"the child shards carried {sorted(late)!r}; expected exactly the later changes"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
