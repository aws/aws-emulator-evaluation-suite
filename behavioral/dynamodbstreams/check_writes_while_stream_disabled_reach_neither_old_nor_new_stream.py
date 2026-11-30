"""writes-while-stream-disabled-reach-neither-old-nor-new-stream."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "writes-while-stream-disabled-reach-neither-old-nor-new-stream"
GROUP = "lifecycle"
SERVICES = ["dynamodbstreams"]


def _allowance(ctx, spare_s: float = 50.0, minimum_s: float = 20.0) -> float:
    """A wait's length in seconds, taken from the runner's remaining time with a floor."""
    remaining = ctx.time_left()
    return max(minimum_s, (300.0 if remaining is None else remaining) - spare_s)


def _until(probe, accept, what: str, budget_s: float):
    """Call probe() until accept(value); raise naming ``what`` and the last value on timeout."""
    stop = time.monotonic() + budget_s
    while True:
        value = probe()
        if accept(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last {value!r}")
        time.sleep(2)


def _discard_table(ddb, table: str) -> None:
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _shards(streams, arn: str) -> list[str]:
    ids, last = [], None
    while True:
        req = {"StreamArn": arn}
        if last:
            req["ExclusiveStartShardId"] = last
        desc = streams.describe_stream(**req)["StreamDescription"]
        ids += [s["ShardId"] for s in desc.get("Shards", [])]
        last = desc.get("LastEvaluatedShardId")
        if not last:
            return ids


def _status(streams, arn: str) -> str:
    return streams.describe_stream(StreamArn=arn)["StreamDescription"]["StreamStatus"]


def _readable(streams, arn: str) -> bool:
    """ENABLED, with shards, and every shard hands out an iterator (it can lag the status)."""
    if _status(streams, arn) != "ENABLED":
        return False
    ids = _shards(streams, arn)
    try:
        for shard in ids:
            streams.get_shard_iterator(StreamArn=arn, ShardId=shard,
                                       ShardIteratorType="TRIM_HORIZON")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return False
    return bool(ids)


def _read_closed_stream(streams, arn: str, budget_s: float) -> list[dict]:
    """Every record of a disabled stream: each closed shard read until its iterator ends."""
    stop = time.monotonic() + budget_s
    records: list[dict] = []
    for shard in _shards(streams, arn):
        it = streams.get_shard_iterator(
            StreamArn=arn, ShardId=shard, ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
        while it:
            page = streams.get_records(ShardIterator=it)
            records += page.get("Records", [])
            it = page.get("NextShardIterator")
            if it and time.monotonic() > stop:
                raise AssertionError(f"closed shard {shard} still had an iterator after "
                                     f"{budget_s:.0f}s")
    return records


def _read_open_stream(streams, arn: str, done, budget_s: float) -> list[dict]:
    """Records of an enabled stream from TRIM_HORIZON on every shard, until done(records)."""
    cursors: dict = {}
    stop = time.monotonic() + budget_s
    records: list[dict] = []
    while True:
        for shard in _shards(streams, arn):
            cursors.setdefault(shard, streams.get_shard_iterator(
                StreamArn=arn, ShardId=shard, ShardIteratorType="TRIM_HORIZON")["ShardIterator"])
        for shard, it in list(cursors.items()):
            if it:
                page = streams.get_records(ShardIterator=it)
                records += page.get("Records", [])
                cursors[shard] = page.get("NextShardIterator")
        if done(records):
            return records
        if time.monotonic() > stop:
            raise AssertionError(
                f"the enabled stream never held the expected records in {budget_s:.0f}s; read "
                f"{[(r['eventName'], r['dynamodb'].get('Keys')) for r in records]!r}")
        time.sleep(1)


def _table_active(ddb, table: str, budget_s: float) -> dict:
    return _until(lambda: ddb.describe_table(TableName=table)["Table"],
                  lambda t: t["TableStatus"] == "ACTIVE", f"table {table} returning to ACTIVE",
                  budget_s)


@tags("axis:negative-delivery", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A write made while a table's stream is disabled is in neither the closed old stream nor
    the re-enabled new one, whose first record of that item is the next change, from that write.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Streams.html
    """
    ddb = ctx.client("dynamodb")
    streams = ctx.client("dynamodbstreams")

    table = ctx.unique_name("sim2real-offgap-")
    created = ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "acct", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "acct", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        StreamSpecification={"StreamEnabled": True, "StreamViewType": "NEW_AND_OLD_IMAGES"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _discard_table(ddb, t))
    _table_active(ddb, table, _allowance(ctx))
    old_arn = created["TableDescription"]["LatestStreamArn"]
    _until(lambda: _readable(streams, old_arn), bool, "the first stream becoming readable",
           _allowance(ctx))

    before = {"acct": {"S": "ledger-before"}}
    ddb.put_item(TableName=table, Item={**before, "bal": {"N": "10"}})
    _read_open_stream(streams, old_arn,
                      lambda rs: any(r["dynamodb"].get("Keys") == before for r in rs),
                      _allowance(ctx))

    ddb.update_table(TableName=table, StreamSpecification={"StreamEnabled": False})
    _until(lambda: _status(streams, old_arn), lambda s: s == "DISABLED",
           "the first stream reaching DISABLED", _allowance(ctx))
    _table_active(ddb, table, _allowance(ctx))

    gap = {"acct": {"S": "ledger-offline"}}
    offline_item = {**gap, "bal": {"N": "20"}}
    ddb.put_item(TableName=table, Item=offline_item)
    assert ddb.get_item(TableName=table, Key=gap, ConsistentRead=True).get("Item") == offline_item, (
        "the write made while the stream is disabled must still land in the table"
    )

    turned_on = ddb.update_table(
        TableName=table,
        StreamSpecification={"StreamEnabled": True, "StreamViewType": "NEW_AND_OLD_IMAGES"},
    )
    new_arn = turned_on["TableDescription"].get("LatestStreamArn")
    assert new_arn and new_arn != old_arn, (
        f"re-enabling must name a new stream, got {'the same ARN' if new_arn == old_arn else new_arn!r}"
    )
    _until(lambda: _readable(streams, new_arn), bool, "the new stream becoming readable",
           _allowance(ctx))
    _table_active(ddb, table, _allowance(ctx))

    # The next change to the same item: per-item ordering puts any record of the offline write
    # ahead of this one on the new stream.
    ddb.update_item(TableName=table, Key=gap, UpdateExpression="SET bal = :b",
                    ExpressionAttributeValues={":b": {"N": "21"}})

    def _has_change(rs):
        return any(r["dynamodb"].get("Keys") == gap for r in rs)

    fresh = _read_open_stream(streams, new_arn, _has_change, _allowance(ctx))
    keyed = [(r["eventName"], r["dynamodb"].get("Keys")) for r in fresh]
    assert keyed == [("MODIFY", gap)], (
        f"the new stream must hold only the post-enable change, not the offline write or earlier "
        f"ones; got {keyed!r}"
    )
    images = fresh[0]["dynamodb"]
    assert images.get("OldImage") == offline_item, (
        f"the change's OldImage must be the item written while disabled, got "
        f"{images.get('OldImage')!r}"
    )
    assert images.get("NewImage") == {**gap, "bal": {"N": "21"}}, (
        f"the change's NewImage must carry bal 21, got {images.get('NewImage')!r}"
    )

    closed = _read_closed_stream(streams, old_arn, _allowance(ctx))
    old_keys = [(r["eventName"], r["dynamodb"].get("Keys")) for r in closed]
    assert old_keys == [("INSERT", before)], (
        f"the disabled stream must hold only the write made before it was disabled, got "
        f"{old_keys!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
