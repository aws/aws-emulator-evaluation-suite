"""delete-of-absent-key-and-remove-of-absent-attribute-stream-no-record."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-of-absent-key-and-remove-of-absent-attribute-stream-no-record"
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


def _until(ctx, reserve_s: float = 60.0) -> float:
    """The monotonic instant a wait gives up: the runner's remaining time less a cleanup reserve."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    return time.monotonic() + max(20.0, left - reserve_s)


def _remove_table(ddb, name: str) -> None:
    """DeleteTable, then poll until DescribeTable answers not-found."""
    ddb.delete_table(TableName=name)
    for _ in range(90):
        try:
            ddb.describe_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"table {name!r} still described 180 s after its delete")


def _make_table(ctx, ddb) -> tuple[str, str]:
    """An on-demand table with a NEW_AND_OLD_IMAGES stream, once ACTIVE: (name, stream ARN)."""
    name = ctx.unique_name("sim2real-noop-")
    ddb.create_table(
        TableName=name,
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        StreamSpecification={"StreamEnabled": True, "StreamViewType": "NEW_AND_OLD_IMAGES"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda n=name: _remove_table(ddb, n), "ResourceNotFoundException"))
    stop = _until(ctx)
    while True:
        desc = ddb.describe_table(TableName=name)["Table"]
        if desc["TableStatus"] == "ACTIVE" and desc.get("LatestStreamArn"):
            return name, desc["LatestStreamArn"]
        if time.monotonic() > stop:
            raise AssertionError(f"the table stayed {desc['TableStatus']!r} without an active stream")
        time.sleep(2)


def _collect(streams, arn: str, want, stop: float) -> list[dict]:
    """All records of the stream, re-read from each shard's trim horizon until ``want`` holds."""
    cursors: dict[str, str | None] = {}
    got: list[dict] = []
    while True:
        start = None
        while True:
            args = {"StreamArn": arn}
            if start:
                args["ExclusiveStartShardId"] = start
            page = streams.describe_stream(**args)["StreamDescription"]
            for shard in page["Shards"]:
                if shard["ShardId"] not in cursors:
                    cursors[shard["ShardId"]] = streams.get_shard_iterator(
                        StreamArn=arn, ShardId=shard["ShardId"], ShardIteratorType="TRIM_HORIZON",
                    )["ShardIterator"]
            start = page.get("LastEvaluatedShardId")
            if not start:
                break
        for shard_id, cursor in list(cursors.items()):
            if cursor:
                batch = streams.get_records(ShardIterator=cursor)
                got.extend(batch["Records"])
                cursors[shard_id] = batch.get("NextShardIterator")
        if want(got):
            return got
        if time.monotonic() > stop:
            raise AssertionError(
                "expected records never arrived; stream holds "
                f"{[(r['eventName'], r['dynamodb'].get('Keys')) for r in got]!r}"
            )
        time.sleep(1)


def _for(records: list[dict], key: dict) -> list[dict]:
    return [r for r in records if r["dynamodb"].get("Keys") == key]


@tags("axis:negative-delivery", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A DeleteItem of a key holding no item and an UpdateItem removing only absent attributes
    change nothing and stream no record, while a REMOVE of every non-key attribute streams a MODIFY
    whose NewImage is the bare key.
    """
    ddb = ctx.client("dynamodb")
    streams = ctx.client("dynamodbstreams")
    table, arn = _make_table(ctx, ddb)

    kept = {"sku": {"S": "kettle-4"}}
    ghost = {"sku": {"S": "never-stored"}}
    full = {**kept, "colour": {"S": "red"}, "stock": {"N": "9"}}
    ddb.put_item(TableName=table, Item=full)

    gone = ddb.delete_item(TableName=table, Key=ghost, ReturnValues="ALL_OLD")
    assert "Attributes" not in gone, (
        f"deleting a key that holds no item has no old item to return, got {gone.get('Attributes')!r}"
    )
    noop = ddb.update_item(TableName=table, Key=kept, UpdateExpression="REMOVE weight, origin",
                           ReturnValues="ALL_NEW")
    assert noop["Attributes"] == full, (
        f"removing attributes the item lacks must leave it as stored, got {noop['Attributes']!r}"
    )

    stripped = ddb.update_item(TableName=table, Key=kept, UpdateExpression="REMOVE colour, stock",
                               ReturnValues="ALL_NEW")
    assert stripped["Attributes"] == kept, (
        f"removing every non-key attribute must leave only the key, got {stripped['Attributes']!r}"
    )
    read = ddb.get_item(TableName=table, Key=kept, ConsistentRead=True).get("Item")
    assert read == kept, f"the stripped item must still exist as its bare key, GetItem gave {read!r}"

    # A later write to the absent key: its records keep write order, so a record of the earlier
    # delete would come before this INSERT.
    later = {**ghost, "colour": {"S": "blue"}}
    ddb.put_item(TableName=table, Item=later)

    def _landed(rs):
        return _for(rs, ghost) and any(r["dynamodb"].get("NewImage") == kept for r in _for(rs, kept))

    recs = _collect(streams, arn, _landed, _until(ctx))
    ghost_recs = _for(recs, ghost)
    assert [(r["eventName"], r["dynamodb"].get("NewImage")) for r in ghost_recs] == [
        ("INSERT", later)
    ], (
        "the key that held no item must stream only the later put's INSERT; got "
        f"{[(r['eventName'], r['dynamodb'].get('OldImage')) for r in ghost_recs]!r}"
    )
    kept_recs = _for(recs, kept)
    names = [r["eventName"] for r in kept_recs]
    assert names == ["INSERT", "MODIFY"], (
        f"the item must stream its put and one MODIFY for the real REMOVE only, got {names!r}"
    )
    change = kept_recs[1]["dynamodb"]
    assert (change.get("OldImage"), change.get("NewImage")) == (full, kept), (
        f"the MODIFY must carry the full item as OldImage and the bare key as NewImage, got "
        f"{(change.get('OldImage'), change.get('NewImage'))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
