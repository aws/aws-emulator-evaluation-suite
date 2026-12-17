"""table-change-records-continue-into-child-shards-named-at-parent-shard-end."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "table-change-records-continue-into-child-shards-named-at-parent-shard-end"
GROUP = "resharding"
SERVICES = ["dynamodb", "kinesis"]

_TAG = "table-change-records-continue-into-child-shards"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_stream(kinesis, name: str) -> None:
    kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        try:
            kinesis.describe_stream_summary(StreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"stream {name!r} still present 90 s after DeleteStream")


def _delete_table(ddb, name: str) -> None:
    """Delete the table and wait until it is gone, so the stream it writes to outlives it."""
    ddb.delete_table(TableName=name)
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            ddb.describe_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"table {name!r} still present 180 s after DeleteTable")


def _until(read, ok, what: str, budget_s: float):
    """Poll ``read()`` until ``ok(value)``; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s} s; last read {value!r}")
        time.sleep(2)


def _stream_status(kinesis, arn: str) -> str:
    return kinesis.describe_stream_summary(StreamARN=arn)["StreamDescriptionSummary"]["StreamStatus"]


def _keys_in(records: list[dict]) -> list[str]:
    """The table key each change record carries, in shard order."""
    return [json.loads(r["Data"])["dynamodb"]["Keys"]["pk"]["S"] for r in records]


def _read_open_shard(kinesis, arn: str, shard_id: str) -> list[dict]:
    """The records an open shard holds now: follow its iterator until an empty batch at the tip."""
    iterator = kinesis.get_shard_iterator(StreamARN=arn, ShardId=shard_id,
                                          ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
    records: list[dict] = []
    for _ in range(30):
        out = kinesis.get_records(StreamARN=arn, ShardIterator=iterator)
        records.extend(out["Records"])
        if not out["Records"] and out.get("MillisBehindLatest") == 0:
            return records
        iterator = out["NextShardIterator"]
        time.sleep(0.5)
    raise AssertionError(f"shard {shard_id!r} never reached its tip; {len(records)} so far")


def _drain_closed_shard(kinesis, arn: str, shard_id: str) -> tuple[list[dict], list[dict]]:
    """Every record of a closed shard and the ChildShards of the answer that ends it."""
    iterator = kinesis.get_shard_iterator(StreamARN=arn, ShardId=shard_id,
                                          ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
    records: list[dict] = []
    # A closed shard can answer empty batches for a while before the answer that ends it.
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        out = kinesis.get_records(StreamARN=arn, ShardIterator=iterator)
        records.extend(out["Records"])
        if out.get("NextShardIterator") is None:
            return records, out.get("ChildShards") or []
        iterator = out["NextShardIterator"]
        time.sleep(1.5)
    raise AssertionError(f"closed shard {shard_id!r} never ended; {len(records)} records read")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """After a split, the closed parent shard keeps the table's earlier change and its last
    GetRecords answer names both children by ChildShards; following them finds every later
    change, and a change made once the parent has ended lands in a child.

    Reference: https://docs.aws.amazon.com/streams/latest/dev/developing-consumers-with-sdk.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/kds.html
    """
    kinesis = ctx.client("kinesis")
    ddb = ctx.client("dynamodb")

    stream = ctx.unique_name("sim2real-xsvc-ddbk-")
    kinesis.create_stream(StreamName=stream, ShardCount=1,
                          StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags={"sim2real": _TAG})
    ctx.on_cleanup(_teardown(lambda: _delete_stream(kinesis, stream), "ResourceNotFoundException"))
    arn = _until(lambda: kinesis.describe_stream_summary(StreamName=stream)[
        "StreamDescriptionSummary"], lambda s: s["StreamStatus"] == "ACTIVE",
        "stream ACTIVE", 180)["StreamARN"]

    table = ctx.unique_name("sim2real-xsvc-ddbk-")
    ddb.create_table(TableName=table, BillingMode="PAY_PER_REQUEST",
                     AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
                     KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
                     Tags=[{"Key": "sim2real", "Value": _TAG}])
    ctx.on_cleanup(_teardown(lambda: _delete_table(ddb, table), "ResourceNotFoundException"))
    _until(lambda: ddb.describe_table(TableName=table)["Table"]["TableStatus"],
           lambda s: s == "ACTIVE", "table ACTIVE", 180)

    ddb.enable_kinesis_streaming_destination(TableName=table, StreamArn=arn)
    _until(lambda: [d["DestinationStatus"] for d in ddb.describe_kinesis_streaming_destination(
        TableName=table)["KinesisDataStreamDestinations"] if d["StreamArn"] == arn],
        lambda s: s == ["ACTIVE"], "streaming destination ACTIVE", 300)

    parent = kinesis.list_shards(StreamARN=arn)["Shards"][0]
    parent_id = parent["ShardId"]
    low = int(parent["HashKeyRange"]["StartingHashKey"])
    high = int(parent["HashKeyRange"]["EndingHashKey"])

    ddb.put_item(TableName=table, Item={"pk": {"S": "before-split"}})
    _until(lambda: _keys_in(_read_open_shard(kinesis, arn, parent_id)),
           lambda keys: "before-split" in keys, "the earlier change in the parent shard", 120)

    middle = (low + high + 1) // 2
    kinesis.split_shard(StreamARN=arn, ShardToSplit=parent_id, NewStartingHashKey=str(middle))

    def split_done() -> dict:
        listed = kinesis.list_shards(StreamARN=arn)["Shards"]
        closed = any(s["ShardId"] == parent_id
                     and "EndingSequenceNumber" in s["SequenceNumberRange"] for s in listed)
        if not closed or _stream_status(kinesis, arn) != "ACTIVE":
            return {}
        return {s["ShardId"]: s for s in listed if s.get("ParentShardId") == parent_id}

    # The split is reported done once the parent lists an ending sequence number, the stream
    # reads ACTIVE and two children of the parent are listed.
    children = _until(split_done, lambda c: len(c) == 2, "the split's two child shards", 180)

    ddb.put_item(TableName=table, Item={"pk": {"S": "after-split"}})

    parent_records, child_shards = _drain_closed_shard(kinesis, arn, parent_id)
    parent_keys = _keys_in(parent_records)
    assert parent_keys[:1] == ["before-split"], (
        f"the closed parent shard starts with change records for {parent_keys[:3]!r}"
    )
    named = {c["ShardId"]: c for c in child_shards}
    assert set(named) == set(children), (
        f"ChildShards at the parent's end named {sorted(named)!r}; ListShards children are "
        f"{sorted(children)!r}"
    )
    for shard_id, child in named.items():
        assert child["ParentShards"] == [parent_id], (
            f"child {shard_id!r} names parents {child['ParentShards']!r}"
        )
        assert child["HashKeyRange"] == children[shard_id]["HashKeyRange"], (
            f"child {shard_id!r} range {child['HashKeyRange']!r} differs from ListShards"
        )
    ranges = sorted((int(c["HashKeyRange"]["StartingHashKey"]),
                     int(c["HashKeyRange"]["EndingHashKey"])) for c in named.values())
    assert ranges == [(low, middle - 1), (middle, high)], (
        f"the children cover {ranges!r}; the split at {middle} of [{low}, {high}] expects halves"
    )

    # The parent's iterator has ended, so a change made now can only land in a child.
    ddb.put_item(TableName=table, Item={"pk": {"S": "after-close"}})

    def child_keys() -> list[str]:
        return [k for shard_id in sorted(named)
                for k in _keys_in(_read_open_shard(kinesis, arn, shard_id))]

    in_children = _until(
        child_keys,
        lambda keys: "after-close" in keys and "after-split" in set(keys) | set(parent_keys),
        "both later changes, the one made after the parent ended in a child shard", 120)
    # Change records are delivered at least once, so a key may repeat.
    seen = set(parent_keys) | set(in_children)
    assert seen == {"before-split", "after-split", "after-close"}, (
        f"following ChildShards from the parent found changes for {sorted(seen)!r}"
    )
    assert "after-close" not in parent_keys and "before-split" not in in_children, (
        f"parent holds {parent_keys!r}, children hold {in_children!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
