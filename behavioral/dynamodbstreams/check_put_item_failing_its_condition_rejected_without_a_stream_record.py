"""put-item-failing-its-condition-rejected-without-a-stream-record."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-item-failing-its-condition-rejected-without-a-stream-record"
GROUP = "capture"
SERVICES = ["dynamodbstreams"]


def _seconds_for_wait(ctx, keep_s: float = 45.0, least_s: float = 20.0) -> float:
    """How long a wait may run: the runner's remaining time less a cleanup share, with a floor."""
    left = ctx.time_left()
    return max(least_s, (300.0 if left is None else left) - keep_s)


def _refusal(fn) -> ClientError:
    """The ClientError fn() raises; a call that succeeds fails the check, naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"the write was expected to be refused, but it returned {answer!r}")


def _remove_table(ddb, table: str) -> None:
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _stream_shards(streams, arn: str) -> list[str]:
    out, after = [], None
    while True:
        args = {"StreamArn": arn, **({"ExclusiveStartShardId": after} if after else {})}
        desc = streams.describe_stream(**args)["StreamDescription"]
        out.extend(s["ShardId"] for s in desc.get("Shards", []))
        after = desc.get("LastEvaluatedShardId")
        if not after:
            return out


def _collect(streams, arn: str, cursors: dict, enough, budget_s: float) -> list[dict]:
    """Follow every shard's iterator, opening new shards at TRIM_HORIZON, until enough(records)."""
    deadline = time.monotonic() + budget_s
    found: list[dict] = []
    while True:
        for shard in _stream_shards(streams, arn):
            if shard not in cursors:
                cursors[shard] = streams.get_shard_iterator(
                    StreamArn=arn, ShardId=shard, ShardIteratorType="TRIM_HORIZON"
                )["ShardIterator"]
        for shard, it in list(cursors.items()):
            if it:
                page = streams.get_records(ShardIterator=it)
                found.extend(page.get("Records", []))
                cursors[shard] = page.get("NextShardIterator")
        if enough(found):
            return found
        if time.monotonic() > deadline:
            raise AssertionError(
                f"records never matched within {budget_s:.0f}s; read "
                f"{[(r['eventName'], r['dynamodb'].get('Keys')) for r in found]!r}"
            )
        time.sleep(1)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A PutItem refused by its ConditionExpression writes no stream record and leaves the item;
    the same condition on a new key, and a met condition on the item, each stream one record.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.ConditionExpressions.html
    """
    ddb = ctx.client("dynamodb")
    streams = ctx.client("dynamodbstreams")

    table = ctx.unique_name("sim2real-condput-")
    made = ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        StreamSpecification={"StreamEnabled": True, "StreamViewType": "NEW_AND_OLD_IMAGES"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _remove_table(ddb, t))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    arn = made["TableDescription"]["LatestStreamArn"]

    deadline = time.monotonic() + _seconds_for_wait(ctx)
    cursors: dict = {}
    while True:
        if streams.describe_stream(StreamArn=arn)["StreamDescription"]["StreamStatus"] == "ENABLED":
            try:
                cursors = {shard: streams.get_shard_iterator(
                    StreamArn=arn, ShardId=shard, ShardIteratorType="TRIM_HORIZON"
                )["ShardIterator"] for shard in _stream_shards(streams, arn)}
            except ClientError as exc:
                # An ENABLED stream can briefly refuse an iterator before its shards serve one.
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        if cursors:
            break
        assert time.monotonic() < deadline, "the new table's stream never became readable"
        time.sleep(2)

    held = {"sku": {"S": "crate-a"}}
    original = {**held, "rev": {"N": "1"}, "bin": {"S": "north"}}
    ddb.put_item(TableName=table, Item=original)

    def _keyed(records, key):
        return [r for r in records if r["dynamodb"].get("Keys") == key]

    seen = _collect(streams, arn, cursors, lambda rs: _keyed(rs, held), _seconds_for_wait(ctx))
    assert [r["eventName"] for r in _keyed(seen, held)] == ["INSERT"], (
        f"the first PutItem must stream one INSERT, got {[r['eventName'] for r in seen]!r}"
    )

    # Create-only-if-absent against an item that exists: the one broken thing.
    clash = {**held, "rev": {"N": "9"}, "bin": {"S": "south"}}
    exc = _refusal(lambda: ddb.put_item(
        TableName=table, Item=clash,
        ConditionExpression="attribute_not_exists(sku)",
        ReturnValuesOnConditionCheckFailure="ALL_OLD",
    ))
    err = exc.response["Error"]
    assert (err.get("Code"), err.get("Message")) == (
        "ConditionalCheckFailedException", "The conditional request failed"), (
        f"expected ConditionalCheckFailedException 'The conditional request failed', got "
        f"{(err.get('Code'), err.get('Message'))!r}"
    )
    assert exc.response.get("Item") == original, (
        f"ALL_OLD on a failed condition must return the stored item {original!r}, got "
        f"{exc.response.get('Item')!r}"
    )
    kept = ddb.get_item(TableName=table, Key=held, ConsistentRead=True).get("Item")
    assert kept == original, f"the refused PutItem must leave the item as it was, got {kept!r}"

    # Positive controls: the same condition on an absent key, then a met condition on the item.
    fresh = {"sku": {"S": "crate-b"}}
    ddb.put_item(TableName=table, Item={**fresh, "rev": {"N": "1"}},
                 ConditionExpression="attribute_not_exists(sku)")
    replaced = {**held, "rev": {"N": "2"}, "bin": {"S": "east"}}
    ddb.put_item(TableName=table, Item=replaced, ConditionExpression="rev = :r",
                 ExpressionAttributeValues={":r": {"N": "1"}})

    def _both(rs):
        return _keyed(rs, fresh) and _keyed(rs, held)

    after = _collect(streams, arn, cursors, _both, _seconds_for_wait(ctx))
    mine = _keyed(after, held)
    # Per-item ordering puts any record of the refused write ahead of the met-condition MODIFY.
    assert [r["eventName"] for r in mine] == ["MODIFY"], (
        f"after its INSERT the item must stream only the met-condition MODIFY, got "
        f"{[(r['eventName'], r['dynamodb'].get('NewImage')) for r in mine]!r}"
    )
    assert mine[0]["dynamodb"].get("OldImage") == original, (
        f"the MODIFY's OldImage must be the item the refusal kept, got "
        f"{mine[0]['dynamodb'].get('OldImage')!r}"
    )
    assert mine[0]["dynamodb"].get("NewImage") == replaced, (
        f"the MODIFY's NewImage must be the replacing item, got "
        f"{mine[0]['dynamodb'].get('NewImage')!r}"
    )
    other = _keyed(after, fresh)
    assert [r["eventName"] for r in other] == ["INSERT"], (
        f"attribute_not_exists on a new key must stream one INSERT, got "
        f"{[r['eventName'] for r in other]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
