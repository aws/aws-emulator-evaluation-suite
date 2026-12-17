"""deleted-table-stream-stays-readable-with-every-shard-closed."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-table-stream-stays-readable-with-every-shard-closed"
GROUP = "stream-retention"
SERVICES = ["dynamodbstreams"]

_PARTITION = "retained"
_LABEL = r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}"
_SHARD_ID = r"shardId-[0-9A-Za-z-]{20,57}"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Deleting a table leaves its stream readable: DISABLED, every shard closed, still listed under
    the table's name, and the shard still serves exactly the change records written before the delete,
    read from TRIM_HORIZON and from AT_SEQUENCE_NUMBER at the first of them.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Streams.html
    """
    ddb = ctx.client("dynamodb")
    streams = ctx.client("dynamodbstreams")
    table = ctx.unique_name("sim2real-behav-dbsgone-")

    created = ddb.create_table(
        TableName=table,
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "sk", "AttributeType": "N"},
        ],
        KeySchema=[
            {"AttributeName": "pk", "KeyType": "HASH"},
            {"AttributeName": "sk", "KeyType": "RANGE"},
        ],
        StreamSpecification={"StreamEnabled": True, "StreamViewType": "NEW_AND_OLD_IMAGES"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _remove_table(ddb, name))
    stream_arn = created["TableDescription"]["LatestStreamArn"]
    label = created["TableDescription"]["LatestStreamLabel"]
    assert re.fullmatch(_LABEL, label), f"LatestStreamLabel {label!r} is not an ISO 8601 timestamp"
    assert re.fullmatch(
        rf"arn:[^:]+:dynamodb:{re.escape(ctx.region)}:{ctx.account}:table/{re.escape(table)}"
        rf"/stream/{re.escape(label)}", stream_arn), (
        f"LatestStreamArn is not the table's stream ARN under its label: {len(stream_arn)} chars")
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    shard_ids = _serving_shards(streams, stream_arn)

    def key(sk: int) -> dict:
        return {"pk": {"S": _PARTITION}, "sk": {"N": str(sk)}}

    ddb.put_item(TableName=table, Item={**key(1), "colour": {"S": "teal"}})
    ddb.put_item(TableName=table, Item={**key(2), "colour": {"S": "amber"}})
    ddb.update_item(
        TableName=table, Key=key(1), UpdateExpression="SET colour = :c",
        ExpressionAttributeValues={":c": {"S": "plum"}})
    ddb.delete_item(TableName=table, Key=key(2))
    expected = [("INSERT", "1"), ("INSERT", "2"), ("MODIFY", "1"), ("REMOVE", "2")]

    holder, before = _find_partition_records(streams, stream_arn, shard_ids, len(expected))
    assert [(r["eventName"], r["dynamodb"]["Keys"]["sk"]["N"]) for r in before] == expected, (
        f"while the table existed its shard held {_summary(before)!r}, expected {expected!r}")
    numbers = [r["dynamodb"]["SequenceNumber"] for r in before]
    assert all(re.fullmatch(r"\d{21,40}", n) for n in numbers), (
        f"sequence numbers off the 21-40 digit form, lengths {[len(n) for n in numbers]!r}")

    ddb.delete_table(TableName=table)
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    desc = _poll(
        lambda: streams.describe_stream(StreamArn=stream_arn)["StreamDescription"],
        lambda d: d["StreamStatus"] == "DISABLED" and d.get("Shards") and all(
            "EndingSequenceNumber" in s["SequenceNumberRange"] for s in d["Shards"]),
        "the deleted table's stream to report DISABLED with every shard closed")
    assert desc["TableName"] == table, (
        f"the deleted table's stream names table {desc['TableName']!r}, expected {table!r}")
    assert desc["StreamViewType"] == "NEW_AND_OLD_IMAGES", (
        f"the deleted table's stream reports view type {desc['StreamViewType']!r}")
    assert holder in {s["ShardId"] for s in desc["Shards"]}, (
        f"the shard that held the records is missing from the deleted table's stream: "
        f"{len(desc['Shards'])} shard(s) listed")

    listed = _streams_for_table(streams, table)
    assert listed == [stream_arn], (
        f"ListStreams for the deleted table's name returned {len(listed)} ARN(s), "
        f"own stream present: {stream_arn in listed!r}")

    oldest = streams.get_shard_iterator(
        StreamArn=stream_arn, ShardId=holder, ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
    trimmed, trim_ended = _drain_closed_shard(streams, oldest)
    assert [r["dynamodb"]["SequenceNumber"] for r in trimmed] == [
        r["dynamodb"]["SequenceNumber"] for r in before], (
        f"from TRIM_HORIZON the closed shard served {_summary(trimmed)!r}, expected the records "
        f"written before the delete, {_summary(before)!r}")
    assert trim_ended, (
        f"reading the closed shard from TRIM_HORIZON never reached a page without "
        f"NextShardIterator; read {_summary(trimmed)!r}")

    cursor = streams.get_shard_iterator(
        StreamArn=stream_arn, ShardId=holder, ShardIteratorType="AT_SEQUENCE_NUMBER",
        SequenceNumber=before[0]["dynamodb"]["SequenceNumber"])["ShardIterator"]
    after, ended = _drain_closed_shard(streams, cursor)
    own = [r for r in after if r["dynamodb"]["Keys"]["pk"]["S"] == _PARTITION]
    assert [r["dynamodb"]["SequenceNumber"] for r in own] == [
        r["dynamodb"]["SequenceNumber"] for r in before], (
        f"after the delete the shard served {_summary(own)!r}, expected the same records as "
        f"before it, {_summary(before)!r}")
    assert len(after) == len(own), (
        f"the table delete added {len(after) - len(own)} record(s) to the shard: {_summary(after)!r}")
    assert ended, (
        f"reading the closed shard of the deleted table past its records never reached a page "
        f"without NextShardIterator; read {_summary(after)!r}")
    modified = own[2]["dynamodb"]
    assert modified["OldImage"]["colour"] == {"S": "teal"}, (
        f"the retained MODIFY record carries old image {modified.get('OldImage')!r}")
    assert modified["NewImage"]["colour"] == {"S": "plum"}, (
        f"the retained MODIFY record carries new image {modified.get('NewImage')!r}")
    removed = own[3]["dynamodb"]
    assert "NewImage" not in removed and removed["OldImage"]["colour"] == {"S": "amber"}, (
        f"the retained REMOVE record carries images {sorted(k for k in removed if k.endswith('Image'))!r}")


def _remove_table(ddb, name: str) -> None:
    """Delete the table if it still exists and wait until it is gone."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25})


def _poll(read, done, what: str, budget_s: float = 120.0):
    """Re-read until ``done(value)``; raise naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(2)


def _serving_shards(streams, stream_arn: str) -> list:
    """Shard ids once the stream is ENABLED and its shards hand out iterators."""
    desc = _poll(
        lambda: streams.describe_stream(StreamArn=stream_arn)["StreamDescription"],
        lambda d: d["StreamStatus"] == "ENABLED" and bool(d.get("Shards")),
        "the new stream to become ENABLED with shards")
    shard_ids = [s["ShardId"] for s in desc["Shards"]]
    malformed = [sid for sid in shard_ids if not re.fullmatch(_SHARD_ID, sid)]
    assert not malformed, f"{len(malformed)} shard id(s) off the shardId- form: {malformed!r}"
    for _try in range(20):
        try:
            for shard_id in shard_ids:
                streams.get_shard_iterator(
                    StreamArn=stream_arn, ShardId=shard_id, ShardIteratorType="TRIM_HORIZON")
            return shard_ids
        except ClientError as exc:
            # Freshly enabled shards can briefly answer not-found before they serve.
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        time.sleep(2)
    raise AssertionError(f"the stream's {len(shard_ids)} shard(s) never handed out an iterator")


def _find_partition_records(streams, stream_arn: str, shard_ids: list, want: int):
    """``(shard_id, records)`` of the shard holding this partition's records, once all arrived."""
    cursors = {sid: streams.get_shard_iterator(
        StreamArn=stream_arn, ShardId=sid, ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
        for sid in shard_ids}
    found: dict = {}
    for _round in range(12):
        for sid, cursor in list(cursors.items()):
            if not cursor:
                continue
            page = streams.get_records(ShardIterator=cursor)
            cursors[sid] = page.get("NextShardIterator")
            found.setdefault(sid, []).extend(
                r for r in page["Records"] if r["dynamodb"]["Keys"]["pk"]["S"] == _PARTITION)
        full = [sid for sid, recs in found.items() if len(recs) >= want]
        if full:
            return full[0], found[full[0]]
        time.sleep(1)
    raise AssertionError(
        f"the partition's {want} change records never all arrived on one shard: "
        f"{ {sid[-8:]: _summary(recs) for sid, recs in found.items() if recs}!r}")


def _drain_closed_shard(streams, cursor: str):
    """``(records, ended)`` reading a closed shard until a page carries no NextShardIterator."""
    records: list = []
    for _page in range(30):
        page = streams.get_records(ShardIterator=cursor)
        records.extend(page["Records"])
        cursor = page.get("NextShardIterator")
        if not cursor:
            return records, True
        if not page["Records"]:
            time.sleep(1)
    return records, False


def _streams_for_table(streams, table: str) -> list:
    """Every stream ARN ListStreams reports under ``table``, following LastEvaluatedStreamArn."""
    arns: list = []
    kwargs = {"TableName": table}
    for _page in range(20):
        resp = streams.list_streams(**kwargs)
        arns.extend(s["StreamArn"] for s in resp["Streams"])
        start = resp.get("LastEvaluatedStreamArn")
        if not start:
            return arns
        kwargs["ExclusiveStartStreamArn"] = start
    raise AssertionError(f"ListStreams for {table!r} never reached its last page")


def _summary(records: list) -> list:
    return [(r["eventName"], r["dynamodb"]["Keys"].get("sk", {}).get("N")) for r in records]


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
