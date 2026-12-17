"""sequence-number-with-positional-iterator-type-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sequence-number-with-positional-iterator-type-rejected"
GROUP = "rejection"
SERVICES = ["dynamodbstreams"]

_REFUSAL = (
    "One or more parameter values were invalid: "
    "SequenceNumber should not be passed for this iterator type"
)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """GetShardIterator refuses a SequenceNumber beside TRIM_HORIZON or LATEST, while each type
    without one positions as documented and AT_SEQUENCE_NUMBER accepts the same number.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_streams_GetShardIterator.html
    """
    ddb = ctx.client("dynamodb")
    streams = ctx.client("dynamodbstreams")
    table = ctx.unique_name("sim2real-behav-dbsseqpos-")

    created = ddb.create_table(
        TableName=table,
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        StreamSpecification={"StreamEnabled": True, "StreamViewType": "KEYS_ONLY"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _delete_table(ddb, name))
    stream_arn = created["TableDescription"]["LatestStreamArn"]
    label = created["TableDescription"]["LatestStreamLabel"]
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}", label), (
        f"LatestStreamLabel {label!r} is not an ISO 8601 timestamp")
    assert re.fullmatch(
        rf"arn:[^:]+:dynamodb:{re.escape(ctx.region)}:{ctx.account}:table/{re.escape(table)}"
        rf"/stream/{re.escape(label)}", stream_arn), (
        f"LatestStreamArn does not name this table's stream under its label: {len(stream_arn)} chars")
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    shard_ids = _ready_shards(streams, stream_arn)

    first_key = {"pk": {"S": "earliest"}}
    ddb.put_item(TableName=table, Item=first_key)
    shard, first = _record_for(streams, stream_arn, shard_ids, first_key)
    sequence = first["dynamodb"]["SequenceNumber"]
    assert re.fullmatch(r"shardId-[0-9A-Za-z-]{20,57}", shard), (
        f"the record's shard id {shard!r} is off the shardId- form")
    assert re.fullmatch(r"\d{21,40}", sequence), (
        f"the record's SequenceNumber is not a 21-40 digit string: {len(sequence)} chars")

    for kind in ("TRIM_HORIZON", "LATEST"):
        code, message = _refusal(lambda k=kind: streams.get_shard_iterator(
            StreamArn=stream_arn, ShardId=shard, ShardIteratorType=k, SequenceNumber=sequence))
        assert code == "ValidationException", (
            f"{kind} with a SequenceNumber must be refused with ValidationException, got {code!r}")
        assert message == _REFUSAL, f"{kind} with a SequenceNumber answered message {message!r}"

    # The legal neighbours: the same requests without the number, and the number with AT_.
    at_seq = streams.get_shard_iterator(
        StreamArn=stream_arn, ShardId=shard, ShardIteratorType="AT_SEQUENCE_NUMBER",
        SequenceNumber=sequence)["ShardIterator"]
    head = _first_batch(streams, at_seq)
    assert [r["dynamodb"]["SequenceNumber"] for r in head][:1] == [sequence], (
        f"AT_SEQUENCE_NUMBER at the record's own number began at "
        f"{[r['dynamodb']['SequenceNumber'] for r in head][:1]!r}")

    trim = streams.get_shard_iterator(
        StreamArn=stream_arn, ShardId=shard, ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
    oldest = _first_batch(streams, trim)
    assert [r["dynamodb"]["Keys"] for r in oldest][:1] == [first_key], (
        f"TRIM_HORIZON without a SequenceNumber began at {[r['dynamodb']['Keys'] for r in oldest][:1]!r}")

    latest = streams.get_shard_iterator(
        StreamArn=stream_arn, ShardId=shard, ShardIteratorType="LATEST")["ShardIterator"]
    now = streams.get_records(ShardIterator=latest)
    assert now["Records"] == [], (
        f"LATEST read records written before it was issued: "
        f"{[r['dynamodb']['Keys'] for r in now['Records']]!r}")
    assert now.get("NextShardIterator"), "LATEST on an open shard returned no NextShardIterator"

    # Effect absent: the refused requests issued no iterator, so the shard is unchanged and open.
    desc = streams.describe_stream(StreamArn=stream_arn)["StreamDescription"]
    entry = next((s for s in desc["Shards"] if s["ShardId"] == shard), None)
    assert entry is not None, f"the record's shard vanished from {len(desc['Shards'])} shard(s)"
    assert "EndingSequenceNumber" not in entry["SequenceNumberRange"], (
        f"the refused requests closed the shard: range {entry['SequenceNumberRange']!r}")


def _delete_table(ddb, name: str) -> None:
    """Delete the table and wait until it is gone; only its not-found code means gone."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25})


def _refusal(fn):
    """``(code, message)`` the call was refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {sorted(result)!r}")


def _ready_shards(streams, stream_arn: str) -> list:
    """Shard ids once the stream is ENABLED and every shard hands out an iterator."""
    deadline = time.monotonic() + 120
    while True:
        desc = streams.describe_stream(StreamArn=stream_arn)["StreamDescription"]
        shard_ids = [s["ShardId"] for s in desc.get("Shards", [])]
        if desc["StreamStatus"] == "ENABLED" and shard_ids:
            try:
                for shard_id in shard_ids:
                    streams.get_shard_iterator(
                        StreamArn=stream_arn, ShardId=shard_id, ShardIteratorType="TRIM_HORIZON")
                return shard_ids
            except ClientError as exc:
                # A just-enabled stream's shards can briefly answer not-found.
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        if time.monotonic() > deadline:
            raise AssertionError(
                f"stream never served its shards: status {desc['StreamStatus']!r}, "
                f"{len(shard_ids)} shard(s)")
        time.sleep(2)


def _record_for(streams, stream_arn: str, shard_ids: list, key: dict):
    """``(shard_id, record)`` of the change record for ``key``, read from each trim horizon."""
    cursors = {sid: streams.get_shard_iterator(
        StreamArn=stream_arn, ShardId=sid, ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
        for sid in shard_ids}
    for _round in range(12):
        for sid, cursor in list(cursors.items()):
            if not cursor:
                continue
            page = streams.get_records(ShardIterator=cursor)
            cursors[sid] = page.get("NextShardIterator")
            for record in page["Records"]:
                if record["dynamodb"]["Keys"] == key:
                    return sid, record
        time.sleep(1)
    raise AssertionError(f"no shard of {len(shard_ids)} delivered the record for {key!r}")


def _first_batch(streams, cursor: str) -> list:
    """The first non-empty page an iterator yields, following it through empty pages."""
    for _read in range(12):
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
