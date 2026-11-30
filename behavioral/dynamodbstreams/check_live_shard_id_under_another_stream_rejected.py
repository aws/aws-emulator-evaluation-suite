"""live-shard-id-under-another-stream-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "live-shard-id-under-another-stream-rejected"
GROUP = "rejection"
SERVICES = ["dynamodbstreams"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A shard id is scoped to its stream: a live shard of one table's stream, named under a second
    table's stream ARN, is refused as a missing shard, while under its own stream it reads its record.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_streams_GetShardIterator.html
    """
    ddb = ctx.client("dynamodb")
    streams = ctx.client("dynamodbstreams")

    owner_table, owner_arn = _stream_table(ctx, ddb, "sim2real-behav-dbsown-")
    other_table, other_arn = _stream_table(ctx, ddb, "sim2real-behav-dbsoth-")
    owner_shards = _serving_shards(ddb, streams, owner_table, owner_arn)
    other_shards = _serving_shards(ddb, streams, other_table, other_arn)

    ddb.put_item(TableName=owner_table, Item={"id": {"S": "scoped"}, "v": {"N": "3"}})
    holder = _shard_holding(streams, owner_arn, owner_shards, "scoped")
    assert holder not in {s["ShardId"] for s in other_shards}, (
        f"the second stream already lists the first stream's shard {holder!r}")

    def borrowed():
        return streams.get_shard_iterator(
            StreamArn=other_arn, ShardId=holder, ShardIteratorType="TRIM_HORIZON")

    got = _refusal(borrowed)
    assert got == ("ResourceNotFoundException",
                   "Requested resource not found: Shard does not exist"), (
        f"a live shard id under another stream's ARN answered {got!r}")

    # Effect absent: the refused request did not attach the shard to the second stream.
    listed = _all_shard_ids(streams, other_arn)
    assert holder not in listed, (
        f"after the refusal the second stream lists the borrowed shard; shards {sorted(listed)!r}")
    assert listed == {s["ShardId"] for s in other_shards}, (
        f"the second stream's shard set changed from {sorted(s['ShardId'] for s in other_shards)!r} "
        f"to {sorted(listed)!r}")

    # The same shard id under its own stream ARN reads the record written to it.
    own = streams.get_shard_iterator(
        StreamArn=owner_arn, ShardId=holder, ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
    records = _read_until_found(streams, own)
    assert [r["dynamodb"]["Keys"] for r in records] == [{"id": {"S": "scoped"}}], (
        f"the shard under its own stream read keys {[r['dynamodb']['Keys'] for r in records]!r}")
    assert records[0]["dynamodb"]["NewImage"]["v"] == {"N": "3"}, (
        f"the shard under its own stream read image {records[0]['dynamodb'].get('NewImage')!r}")

    # And the identical refused request is still refused: the refusal is a fact, not a race.
    again = _refusal(borrowed)
    assert again == got, f"repeating the borrowed-shard request answered {again!r}, then {got!r}"


def _stream_table(ctx, ddb, prefix: str):
    """A fresh on-demand table with a NEW_IMAGE stream, deleted (and waited gone) at cleanup."""
    name = ctx.unique_name(prefix)
    made = ddb.create_table(
        TableName=name,
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        StreamSpecification={"StreamEnabled": True, "StreamViewType": "NEW_IMAGE"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=name: _remove_table(ddb, n))
    return name, made["TableDescription"]["LatestStreamArn"]


def _remove_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 12})


def _serving_shards(ddb, streams, table: str, stream_arn: str) -> list:
    """The stream's shards once the table is ACTIVE and its first shard issues an iterator."""
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    for _attempt in range(20):
        desc = streams.describe_stream(StreamArn=stream_arn)["StreamDescription"]
        shards = desc.get("Shards", [])
        if desc["StreamStatus"] == "ENABLED" and shards:
            try:
                streams.get_shard_iterator(
                    StreamArn=stream_arn, ShardId=shards[0]["ShardId"],
                    ShardIteratorType="TRIM_HORIZON")
                return shards
            except ClientError as exc:
                # Shards of a just-enabled stream can be listed a moment before they serve.
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        time.sleep(2)
    raise AssertionError(f"the stream of {table} never served its shards")


def _shard_holding(streams, stream_arn: str, shards: list, key: str) -> str:
    """The id of the shard whose records carry ``key``, read from each trim horizon."""
    cursors = {s["ShardId"]: streams.get_shard_iterator(
        StreamArn=stream_arn, ShardId=s["ShardId"],
        ShardIteratorType="TRIM_HORIZON")["ShardIterator"] for s in shards}
    for _round in range(15):
        for shard_id, cursor in list(cursors.items()):
            if not cursor:
                continue
            page = streams.get_records(ShardIterator=cursor)
            cursors[shard_id] = page.get("NextShardIterator")
            if any(r["dynamodb"]["Keys"] == {"id": {"S": key}} for r in page["Records"]):
                return shard_id
        time.sleep(1)
    raise AssertionError(f"none of {len(shards)} shard(s) delivered the record for {key!r}")


def _read_until_found(streams, cursor: str) -> list:
    """The first batch holding records, following the iterator through empty batches."""
    for _read in range(15):
        if not cursor:
            break
        page = streams.get_records(ShardIterator=cursor)
        if page["Records"]:
            return page["Records"]
        cursor = page.get("NextShardIterator")
        time.sleep(1)
    return []


def _all_shard_ids(streams, stream_arn: str) -> set:
    ids: set = set()
    start = None
    while True:
        kwargs = {"StreamArn": stream_arn}
        if start:
            kwargs["ExclusiveStartShardId"] = start
        desc = streams.describe_stream(**kwargs)["StreamDescription"]
        ids.update(s["ShardId"] for s in desc.get("Shards", []))
        start = desc.get("LastEvaluatedShardId")
        if not start:
            return ids


def _refusal(call):
    """``(code, message)`` of the refused call; an accepted call raises with what came back."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {answer!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
