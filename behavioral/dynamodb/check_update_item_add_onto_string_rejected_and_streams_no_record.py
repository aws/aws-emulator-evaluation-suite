"""update-item-add-onto-string-rejected-and-streams-no-record."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-add-onto-string-rejected-and-streams-no-record"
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


def _limit(ctx, hold_back_s: float = 60.0) -> float:
    """The latest monotonic time a wait may run to, holding back time for cleanup."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    return time.monotonic() + max(20.0, left - hold_back_s)


def _drop(ddb, name: str) -> None:
    """DeleteTable followed by a bounded poll until the table is not found."""
    ddb.delete_table(TableName=name)
    for _ in range(90):
        try:
            ddb.describe_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"DeleteTable of {name!r} had not finished after 180 s")


def _counter_table(ctx, ddb) -> tuple[str, str]:
    """On-demand table with a NEW_AND_OLD_IMAGES stream; returned once ACTIVE as (name, stream ARN)."""
    name = ctx.unique_name("sim2real-addstr-")
    ddb.create_table(
        TableName=name,
        KeySchema=[{"AttributeName": "k", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "k", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        StreamSpecification={"StreamEnabled": True, "StreamViewType": "NEW_AND_OLD_IMAGES"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda n=name: _drop(ddb, n), "ResourceNotFoundException"))
    end = _limit(ctx)
    while True:
        tbl = ddb.describe_table(TableName=name)["Table"]
        if tbl["TableStatus"] == "ACTIVE" and tbl.get("LatestStreamArn"):
            return name, tbl["LatestStreamArn"]
        if time.monotonic() > end:
            raise AssertionError(f"table never reached ACTIVE with a stream, last {tbl['TableStatus']!r}")
        time.sleep(2)


def _gather(streams, arn: str, complete, end: float) -> list[dict]:
    """Stream records across all shards from TRIM_HORIZON, polled until ``complete(records)``."""
    its: dict[str, str | None] = {}
    acc: list[dict] = []
    while True:
        cursor = None
        while True:
            opt = {"ExclusiveStartShardId": cursor} if cursor else {}
            sd = streams.describe_stream(StreamArn=arn, **opt)["StreamDescription"]
            for sh in sd["Shards"]:
                if sh["ShardId"] not in its:
                    its[sh["ShardId"]] = streams.get_shard_iterator(
                        StreamArn=arn, ShardId=sh["ShardId"], ShardIteratorType="TRIM_HORIZON",
                    )["ShardIterator"]
            cursor = sd.get("LastEvaluatedShardId")
            if not cursor:
                break
        for sid, it in list(its.items()):
            if it:
                got = streams.get_records(ShardIterator=it)
                acc.extend(got["Records"])
                its[sid] = got.get("NextShardIterator")
        if complete(acc):
            return acc
        if time.monotonic() > end:
            raise AssertionError(
                f"stream lacks the awaited records; it holds "
                f"{[(r['eventName'], r['dynamodb'].get('OldImage')) for r in acc]!r}"
            )
        time.sleep(1)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateItem ADD onto a string attribute is refused with ValidationException, leaves the item
    as stored and streams no record; ADD onto the item's number attribute is accepted and
    streams one MODIFY whose OldImage is the untouched item.
    """
    ddb = ctx.client("dynamodb")
    streams = ctx.client("dynamodbstreams")
    table, arn = _counter_table(ctx, ddb)

    key = {"k": {"S": "meter"}}
    item = {**key, "label": {"S": "seven"}, "hits": {"N": "7"}}
    ddb.put_item(TableName=table, Item=item)

    def _add(attr: str):
        return ddb.update_item(
            TableName=table, Key=key, UpdateExpression=f"ADD {attr} :one",
            ExpressionAttributeValues={":one": {"N": "1"}}, ReturnValues="UPDATED_NEW",
        )

    try:
        resp = _add("label")
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"ADD onto a string attribute was accepted: {resp!r}")
    assert got == ("ValidationException",
                   "An operand in the update expression has an incorrect data type"), (
        f"ADD onto a string answered {got!r}"
    )
    held = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert held == item, f"the refused ADD must leave the item as stored, found {held!r}"

    resp = _add("hits")
    assert resp.get("Attributes") == {"hits": {"N": "8"}}, (
        f"ADD onto the number attribute must yield hits 8, got {resp.get('Attributes')!r}"
    )
    held = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert held == {**item, "hits": {"N": "8"}}, f"after the accepted ADD the item is {held!r}"

    # An item's records keep write order, so a record of the refused ADD would sit before the
    # MODIFY of the accepted one.
    bumped = {**item, "hits": {"N": "8"}}
    recs = _gather(streams, arn,
                   lambda rs: any(r["dynamodb"].get("NewImage") == bumped for r in rs), _limit(ctx))
    mine = [(r["eventName"], r["dynamodb"].get("OldImage"), r["dynamodb"].get("NewImage"))
            for r in recs if r["dynamodb"].get("Keys") == key]
    assert mine == [("INSERT", None, item), ("MODIFY", item, bumped)], (
        f"the item must stream its INSERT and one MODIFY from the stored item only, got {mine!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
