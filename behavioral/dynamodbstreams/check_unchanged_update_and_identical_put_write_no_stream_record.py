"""unchanged-update-and-identical-put-write-no-stream-record."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unchanged-update-and-identical-put-write-no-stream-record"
GROUP = "capture"
SERVICES = ["dynamodbstreams"]


def _wait_budget(ctx, reserve_s: float = 45.0, floor_s: float = 20.0) -> float:
    """Seconds a wait may take: what the runner leaves, less a cleanup reserve, never below floor."""
    left = ctx.time_left()
    if left is None:
        left = 300.0
    return max(floor_s, left - reserve_s)


def _drop_table(ddb, name: str) -> None:
    """Delete the table and wait until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _streamed_table(ctx, ddb) -> tuple[str, str]:
    """An on-demand table with a NEW_AND_OLD_IMAGES stream: (table name, stream ARN)."""
    name = ctx.unique_name("sim2real-noopcap-")
    made = ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        StreamSpecification={"StreamEnabled": True, "StreamViewType": "NEW_AND_OLD_IMAGES"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=name: _drop_table(ddb, n))
    ddb.get_waiter("table_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    arn = made["TableDescription"].get("LatestStreamArn")
    assert arn, f"CreateTable with a stream returned no LatestStreamArn: {made['TableDescription']!r}"
    return name, arn


class _ShardReader:
    """Reads every shard of one stream from TRIM_HORIZON, picking up shards that appear later."""

    def __init__(self, streams, arn: str):
        self._streams = streams
        self._arn = arn
        self._cursor: dict[str, str | None] = {}

    def _shard_ids(self) -> list[str]:
        ids, start = [], None
        while True:
            kw = {"StreamArn": self._arn}
            if start:
                kw["ExclusiveStartShardId"] = start
            desc = self._streams.describe_stream(**kw)["StreamDescription"]
            ids.extend(s["ShardId"] for s in desc.get("Shards", []))
            start = desc.get("LastEvaluatedShardId")
            if not start:
                return ids

    def ready(self, budget_s: float) -> None:
        """Wait until the stream is ENABLED and each of its shards hands out an iterator."""
        deadline = time.monotonic() + budget_s
        while True:
            status = self._streams.describe_stream(StreamArn=self._arn)["StreamDescription"][
                "StreamStatus"]
            ids = self._shard_ids() if status == "ENABLED" else []
            if ids:
                try:
                    for sid in ids:
                        self._open(sid)
                    return
                except ClientError as exc:
                    # An ENABLED stream can briefly refuse an iterator before its shards serve one.
                    if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                        raise
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"stream never became readable within {budget_s:.0f}s; last status {status!r}"
                )
            time.sleep(2)

    def _open(self, sid: str) -> None:
        if sid not in self._cursor:
            self._cursor[sid] = self._streams.get_shard_iterator(
                StreamArn=self._arn, ShardId=sid, ShardIteratorType="TRIM_HORIZON"
            )["ShardIterator"]

    def pull(self) -> list[dict]:
        """One GetRecords per live iterator; returns the records read, in shard order."""
        for sid in self._shard_ids():
            self._open(sid)
        got: list[dict] = []
        for sid, it in list(self._cursor.items()):
            if it is None:
                continue
            page = self._streams.get_records(ShardIterator=it)
            got.extend(page.get("Records", []))
            self._cursor[sid] = page.get("NextShardIterator")
        return got

    def until(self, done, budget_s: float) -> list[dict]:
        """Every record read until ``done(records_so_far)`` holds; raises if the budget runs out."""
        deadline = time.monotonic() + budget_s
        seen: list[dict] = []
        while True:
            seen.extend(self.pull())
            if done(seen):
                return seen
            if time.monotonic() > deadline:
                summary = [(r["eventName"], r["dynamodb"].get("Keys")) for r in seen]
                raise AssertionError(f"stream did not reach the expected records in "
                                     f"{budget_s:.0f}s; read {summary!r}")
            time.sleep(1)


def _for_key(records: list[dict], key: dict) -> list[dict]:
    return [r for r in records if r["dynamodb"].get("Keys") == key]


@tags("axis:negative-delivery", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An UpdateItem that sets every attribute to its stored value, and a PutItem of the identical
    item, write no stream record; the item's next changing update is the record after its INSERT.

    Reference: https://repost.aws/knowledge-center/dynamodb-missing-records-streams
    """
    ddb = ctx.client("dynamodb")
    streams = ctx.client("dynamodbstreams")

    table, arn = _streamed_table(ctx, ddb)
    reader = _ShardReader(streams, arn)
    reader.ready(_wait_budget(ctx))

    key = {"id": {"S": "gadget-7"}}
    item = {**key, "qty": {"N": "4"}, "colour": {"S": "teal"}}
    ddb.put_item(TableName=table, Item=item)

    inserted = reader.until(lambda rs: _for_key(rs, key), _wait_budget(ctx))
    first = _for_key(inserted, key)
    assert [r["eventName"] for r in first] == ["INSERT"], (
        f"the first write must reach the stream as one INSERT; got "
        f"{[r['eventName'] for r in first]!r}"
    )

    # Neither write below changes any attribute of the stored item.
    same = ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="SET qty = :q, colour = :c",
        ExpressionAttributeValues={":q": {"N": "4"}, ":c": {"S": "teal"}},
        ReturnValues="ALL_NEW",
    )
    assert same["Attributes"] == item, (
        f"an UpdateItem to the stored values must leave the item as it was; got "
        f"{same['Attributes']!r}"
    )
    ddb.put_item(TableName=table, Item=item)
    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert stored == item, f"the item must be unchanged by both writes; GetItem returned {stored!r}"

    # A changing update: per-item ordering puts any record of the writes above before this one.
    ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="SET qty = :q",
        ExpressionAttributeValues={":q": {"N": "5"}},
    )

    def _changed(rs):
        return any(r["eventName"] == "MODIFY"
                   and r["dynamodb"].get("NewImage", {}).get("qty") == {"N": "5"}
                   for r in _for_key(rs, key))

    later = reader.until(_changed, _wait_budget(ctx))
    mine = _for_key(later, key)
    names = [r["eventName"] for r in mine]
    assert names == ["MODIFY"], (
        f"after the INSERT, the only record for the item must be the changing update's MODIFY; "
        f"got {names!r} with images "
        f"{[(r['dynamodb'].get('OldImage'), r['dynamodb'].get('NewImage')) for r in mine]!r}"
    )
    payload = mine[0]["dynamodb"]
    assert payload.get("OldImage") == item, (
        f"the MODIFY's OldImage must be the unchanged item {item!r}, got {payload.get('OldImage')!r}"
    )
    assert payload.get("NewImage") == {**item, "qty": {"N": "5"}}, (
        f"the MODIFY's NewImage must carry qty 5 and the other attributes as stored, got "
        f"{payload.get('NewImage')!r}"
    )
    assert int(payload["SequenceNumber"]) > int(first[0]["dynamodb"]["SequenceNumber"]), (
        "the MODIFY's sequence number must follow the INSERT's"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
