"""batch-write-identical-put-and-absent-delete-stream-no-record."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-write-identical-put-and-absent-delete-stream-no-record"
GROUP = "streams"
SERVICES = ["dynamodb"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _give_up_at(ctx, spare_s: float = 60.0) -> float:
    """When a wait stops: the runner's time left, minus room for cleanup."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    return time.monotonic() + max(20.0, left - spare_s)


def _table_gone(ddb, name: str) -> None:
    """Delete the table and wait for DescribeTable to stop finding it."""
    ddb.delete_table(TableName=name)
    for _ in range(90):
        try:
            ddb.describe_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"DescribeTable still finds {name!r} 180 s after DeleteTable")


def _stream_table(ctx, ddb) -> tuple[str, str]:
    """Create an on-demand NEW_AND_OLD_IMAGES-streamed table; return (name, stream ARN) once ACTIVE."""
    name = ctx.unique_name("sim2real-bwnoop-")
    ddb.create_table(
        TableName=name,
        KeySchema=[{"AttributeName": "code", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "code", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        StreamSpecification={"StreamEnabled": True, "StreamViewType": "NEW_AND_OLD_IMAGES"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda n=name: _table_gone(ddb, n), "ResourceNotFoundException"))
    stop = _give_up_at(ctx)
    while True:
        t = ddb.describe_table(TableName=name)["Table"]
        if t["TableStatus"] == "ACTIVE" and t.get("LatestStreamArn"):
            return name, t["LatestStreamArn"]
        if time.monotonic() > stop:
            raise AssertionError(f"table status {t['TableStatus']!r}, stream ARN never published")
        time.sleep(2)


def _batch(ddb, table: str, requests: list[dict]) -> None:
    """BatchWriteItem, resending any UnprocessedItems a bounded number of times."""
    pending = {table: requests}
    for attempt in range(6):
        pending = ddb.batch_write_item(RequestItems=pending).get("UnprocessedItems") or {}
        if not pending:
            return
        time.sleep(min(2.0, 0.25 * 2 ** attempt))
    raise AssertionError(f"BatchWriteItem left {pending!r} unprocessed after 6 attempts")


def _read_stream(streams, arn: str, ready, stop: float) -> list[dict]:
    """Every record on every shard from the trim horizon, polled until ``ready(records)``."""
    heads: dict[str, str | None] = {}
    out: list[dict] = []
    while True:
        after = None
        while True:
            kw = {"StreamArn": arn, **({"ExclusiveStartShardId": after} if after else {})}
            sd = streams.describe_stream(**kw)["StreamDescription"]
            for sh in sd["Shards"]:
                if sh["ShardId"] not in heads:
                    heads[sh["ShardId"]] = streams.get_shard_iterator(
                        StreamArn=arn, ShardId=sh["ShardId"], ShardIteratorType="TRIM_HORIZON",
                    )["ShardIterator"]
            after = sd.get("LastEvaluatedShardId")
            if not after:
                break
        for sid, head in list(heads.items()):
            if head:
                res = streams.get_records(ShardIterator=head)
                out.extend(res["Records"])
                heads[sid] = res.get("NextShardIterator")
        if ready(out):
            return out
        if time.monotonic() > stop:
            raise AssertionError(
                f"stream never held the awaited records; saw "
                f"{[(r['eventName'], r['dynamodb'].get('Keys')) for r in out]!r}"
            )
        time.sleep(1)


def _keyed(records: list[dict], key: dict) -> list[dict]:
    return [r for r in records if r["dynamodb"].get("Keys") == key]


@tags("axis:negative-delivery", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """In one BatchWriteItem, a PutRequest of an item identical to the stored one and a
    DeleteRequest of a key holding no item stream no record; the new item's PutRequest in the
    same batch streams its INSERT.
    """
    ddb = ctx.client("dynamodb")
    streams = ctx.client("dynamodbstreams")
    table, arn = _stream_table(ctx, ddb)

    same = {"code": {"S": "same"}}
    absent = {"code": {"S": "absent"}}
    fresh = {"code": {"S": "fresh"}}
    stored = {**same, "size": {"N": "12"}, "tone": {"S": "amber"}}
    ddb.put_item(TableName=table, Item=stored)
    added = {**fresh, "size": {"N": "1"}}

    _batch(ddb, table, [
        {"PutRequest": {"Item": stored}},
        {"DeleteRequest": {"Key": absent}},
        {"PutRequest": {"Item": added}},
    ])
    for key, want in ((same, stored), (absent, None), (fresh, added)):
        got = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
        assert got == want, f"after the batch, key {key!r} must hold {want!r}, GetItem gave {got!r}"

    # Records of one item keep write order: a record from the batch for either key would come
    # before the record of the change made to it here.
    changed = {**stored, "size": {"N": "13"}}
    ddb.put_item(TableName=table, Item=changed)
    later = {**absent, "size": {"N": "5"}}
    ddb.put_item(TableName=table, Item=later)

    def _ready(rs):
        return (_keyed(rs, fresh) and _keyed(rs, absent)
                and any(r["dynamodb"].get("NewImage") == changed for r in _keyed(rs, same)))

    recs = _read_stream(streams, arn, _ready, _give_up_at(ctx))
    same_recs = [(r["eventName"], r["dynamodb"].get("NewImage")) for r in _keyed(recs, same)]
    assert same_recs == [("INSERT", stored), ("MODIFY", changed)], (
        f"the identical PutRequest must stream nothing between the item's INSERT and its real "
        f"change, got {same_recs!r}"
    )
    absent_recs = [(r["eventName"], r["dynamodb"].get("NewImage")) for r in _keyed(recs, absent)]
    assert absent_recs == [("INSERT", later)], (
        f"the DeleteRequest of a key holding no item must stream nothing, got {absent_recs!r}"
    )
    fresh_recs = [(r["eventName"], r["dynamodb"].get("NewImage")) for r in _keyed(recs, fresh)]
    assert fresh_recs == [("INSERT", added)], (
        f"the batch's new item must stream one INSERT of what it wrote, got {fresh_recs!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
