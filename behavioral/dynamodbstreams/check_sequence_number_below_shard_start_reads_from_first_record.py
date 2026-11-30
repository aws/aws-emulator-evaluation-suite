"""sequence-number-below-shard-start-reads-from-first-record."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sequence-number-below-shard-start-reads-from-first-record"
GROUP = "iterator-positioning"
SERVICES = ["dynamodbstreams"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """On an untrimmed shard, a sequence number one below the shard's starting sequence number is
    no trimmed read: AT_ and AFTER_SEQUENCE_NUMBER iterators from it both start at the first record.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_streams_GetShardIterator.html
    """
    ddb = ctx.client("dynamodb")
    streams = ctx.client("dynamodbstreams")
    table = ctx.unique_name("sim2real-behav-dbsbelow-")

    created = ddb.create_table(
        TableName=table,
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        StreamSpecification={"StreamEnabled": True, "StreamViewType": "NEW_IMAGE"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _drop_table(ddb, name))
    stream_arn = created["TableDescription"]["LatestStreamArn"]
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    shards = _open_shards(streams, stream_arn)

    ddb.put_item(TableName=table, Item={"id": {"S": "first"}, "n": {"N": "11"}})
    holder, first = _locate_record(streams, stream_arn, shards, "first")

    start = next(s["SequenceNumberRange"]["StartingSequenceNumber"]
                 for s in shards if s["ShardId"] == holder)
    record_seq = first["dynamodb"]["SequenceNumber"]
    assert int(record_seq) >= int(start), (
        f"the record's sequence number {record_seq} lies below its shard's start {start}")
    below = str(int(start) - 1).zfill(len(start))

    for kind in ("AT_SEQUENCE_NUMBER", "AFTER_SEQUENCE_NUMBER"):
        cursor = streams.get_shard_iterator(
            StreamArn=stream_arn, ShardId=holder, ShardIteratorType=kind,
            SequenceNumber=below)["ShardIterator"]
        got = _first_records(streams, cursor)
        assert got, f"{kind} one below the shard start returned no record from the shard"
        head = got[0]["dynamodb"]
        assert head["SequenceNumber"] == record_seq, (
            f"{kind} one below the shard start must begin at the shard's first record "
            f"{record_seq}, began at {head['SequenceNumber']!r}")
        assert head["Keys"] == {"id": {"S": "first"}}, (
            f"{kind} one below the shard start read keys {head['Keys']!r}")
        assert head["NewImage"]["n"] == {"N": "11"}, (
            f"{kind} one below the shard start read image {head.get('NewImage')!r}")

    # The neighbour at the record itself: AFTER it skips the record, AT it includes it.
    after_own = streams.get_shard_iterator(
        StreamArn=stream_arn, ShardId=holder, ShardIteratorType="AFTER_SEQUENCE_NUMBER",
        SequenceNumber=record_seq)["ShardIterator"]
    later = streams.get_records(ShardIterator=after_own)["Records"]
    assert all(r["dynamodb"]["SequenceNumber"] != record_seq for r in later), (
        f"AFTER_SEQUENCE_NUMBER at the record's own number returned that record: {later!r}")
    at_own = streams.get_shard_iterator(
        StreamArn=stream_arn, ShardId=holder, ShardIteratorType="AT_SEQUENCE_NUMBER",
        SequenceNumber=record_seq)["ShardIterator"]
    own = _first_records(streams, at_own)
    assert [r["dynamodb"]["SequenceNumber"] for r in own][:1] == [record_seq], (
        f"AT_SEQUENCE_NUMBER at the record's own number began at "
        f"{[r['dynamodb']['SequenceNumber'] for r in own][:1]!r}, expected {record_seq}")


def _drop_table(ddb, name: str) -> None:
    """Delete the table and wait until it is gone; only its not-found code means gone."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 20})


def _open_shards(streams, stream_arn: str) -> list:
    """The stream's shards once it is ENABLED and its first shard accepts an iterator."""
    deadline = time.monotonic() + 120
    while True:
        desc = streams.describe_stream(StreamArn=stream_arn)["StreamDescription"]
        shards = desc.get("Shards", [])
        if desc["StreamStatus"] == "ENABLED" and shards:
            try:
                streams.get_shard_iterator(
                    StreamArn=stream_arn, ShardId=shards[0]["ShardId"],
                    ShardIteratorType="TRIM_HORIZON")
                return shards
            except ClientError as exc:
                # A just-enabled stream can briefly answer this before its shards serve.
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        if time.monotonic() > deadline:
            raise AssertionError(
                f"stream never served its shards: status {desc['StreamStatus']!r}, "
                f"{len(shards)} shard(s)")
        time.sleep(2)


def _locate_record(streams, stream_arn: str, shards: list, key: str):
    """``(shard_id, record)`` of the one record for ``key``, read from each shard's trim horizon."""
    cursors = {s["ShardId"]: streams.get_shard_iterator(
        StreamArn=stream_arn, ShardId=s["ShardId"],
        ShardIteratorType="TRIM_HORIZON")["ShardIterator"] for s in shards}
    for _round in range(15):
        for shard_id in list(cursors):
            cursor = cursors[shard_id]
            if cursor is None:
                continue
            page = streams.get_records(ShardIterator=cursor)
            cursors[shard_id] = page.get("NextShardIterator")
            for record in page["Records"]:
                if record["dynamodb"]["Keys"] == {"id": {"S": key}}:
                    return shard_id, record
        time.sleep(1)
    raise AssertionError(f"no shard of {len(shards)} delivered the record for {key!r}")


def _first_records(streams, cursor: str) -> list:
    """The first non-empty batch an iterator yields, following it through empty batches."""
    for _read in range(15):
        if not cursor:
            break
        page = streams.get_records(ShardIterator=cursor)
        if page["Records"]:
            return page["Records"]
        cursor = page.get("NextShardIterator")
        time.sleep(1)
    return []


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
