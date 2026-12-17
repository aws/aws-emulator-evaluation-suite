"""open-shard-has-no-ending-sequence-number-and-takes-later-writes."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "open-shard-has-no-ending-sequence-number-and-takes-later-writes"
GROUP = "lifecycle"
SERVICES = ["dynamodbstreams"]

_SETTLED = ("ENABLED", "DISABLED")


def _drop_table_when_settled(ddb, streams, table: str, stream_arn: str) -> None:
    """Delete the table once its stream is not mid-transition, then wait until it is gone."""
    for _ in range(8):
        try:
            status = streams.describe_stream(StreamArn=stream_arn)["StreamDescription"]["StreamStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            break
        if status in _SETTLED:
            break
        time.sleep(2.0)
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 20})


def _ready_shards(streams, stream_arn: str, budget_s: float) -> list[str]:
    """Shard ids once the stream is ENABLED and every shard hands out a TRIM_HORIZON iterator."""
    deadline = time.monotonic() + budget_s
    seen = None
    while True:
        desc = streams.describe_stream(StreamArn=stream_arn)["StreamDescription"]
        ids = [s["ShardId"] for s in desc.get("Shards", [])]
        seen = (desc["StreamStatus"], len(ids))
        if desc["StreamStatus"] == "ENABLED" and ids:
            try:
                for sid in ids:
                    streams.get_shard_iterator(
                        StreamArn=stream_arn, ShardId=sid, ShardIteratorType="TRIM_HORIZON")
                return ids
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
                seen = (desc["StreamStatus"], "shard not yet readable")
        if time.monotonic() > deadline:
            raise AssertionError(f"stream never became readable in {budget_s}s; last saw {seen!r}")
        time.sleep(2.0)


def _ranges(streams, stream_arn: str) -> dict[str, dict]:
    """ShardId -> SequenceNumberRange, over every DescribeStream page."""
    out: dict[str, dict] = {}
    kwargs = {"StreamArn": stream_arn}
    for _ in range(20):
        desc = streams.describe_stream(**kwargs)["StreamDescription"]
        out.update({s["ShardId"]: s["SequenceNumberRange"] for s in desc.get("Shards", [])})
        last = desc.get("LastEvaluatedShardId")
        if not last:
            return out
        kwargs["ExclusiveStartShardId"] = last
    raise AssertionError("DescribeStream kept paging past 20 pages of shards")


def _next_record(streams, iterator: str, budget_s: float) -> tuple[dict | None, str | None]:
    """The first record the iterator chain yields within ``budget_s``, and the iterator after it."""
    deadline = time.monotonic() + budget_s
    while iterator:
        page = streams.get_records(ShardIterator=iterator)
        iterator = page.get("NextShardIterator")
        if page["Records"]:
            return page["Records"][0], iterator
        if time.monotonic() > deadline:
            return None, iterator
        time.sleep(1.0)
    return None, None


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A shard whose SequenceNumberRange has a StartingSequenceNumber and no EndingSequenceNumber
    is open: an iterator parked after its last record later yields a new write from that shard.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_streams_SequenceNumberRange.html
    """
    ddb = ctx.client("dynamodb")
    streams = ctx.client("dynamodbstreams")
    budget = 150.0

    table = ctx.unique_name("sim2real-behav-dbsopen-")
    created = ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "sensor", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "sensor", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        StreamSpecification={"StreamEnabled": True, "StreamViewType": "NEW_IMAGE"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    stream_arn = created["TableDescription"]["LatestStreamArn"]
    ctx.on_cleanup(lambda: _drop_table_when_settled(ddb, streams, table, stream_arn))
    assert isinstance(stream_arn, str) and f":table/{table}/stream/" in stream_arn, (
        f"CreateTable must return the new stream's ARN under the table, got {stream_arn!r}"
    )
    shard_ids = _ready_shards(streams, stream_arn, budget)

    item = {"sensor": {"S": "thermometer-7"}}
    ddb.put_item(TableName=table, Item={**item, "reading": {"N": "18"}})

    first, shard = None, None
    for _round in range(4):
        for sid in shard_ids:
            it = streams.get_shard_iterator(
                StreamArn=stream_arn, ShardId=sid, ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
            rec, _rest = _next_record(streams, it, 4.0)
            if rec is not None:
                first, shard = rec, sid
                break
        if first is not None:
            break
    assert first is not None, f"the first write reached none of the {len(shard_ids)} shards"
    first_seq = first["dynamodb"]["SequenceNumber"]
    assert first["dynamodb"]["NewImage"]["reading"] == {"N": "18"}, first["dynamodb"]

    before = _ranges(streams, stream_arn)
    assert shard in before, "DescribeStream no longer lists the shard that took the write"
    rng = before[shard]
    assert "EndingSequenceNumber" not in rng, (
        f"a shard still taking writes must have no EndingSequenceNumber; its range is {rng!r}"
    )
    start = rng.get("StartingSequenceNumber", "")
    assert start.isdigit() and int(start) <= int(first_seq), (
        f"the open shard's StartingSequenceNumber {start!r} must be a number at or below its "
        f"first record's {first_seq!r}"
    )

    # An iterator parked after the only record; an open shard must still serve what comes next.
    parked = streams.get_shard_iterator(
        StreamArn=stream_arn, ShardId=shard, ShardIteratorType="AFTER_SEQUENCE_NUMBER",
        SequenceNumber=first_seq)["ShardIterator"]
    ddb.put_item(TableName=table, Item={**item, "reading": {"N": "21"}})
    second, _after = _next_record(streams, parked, budget)
    assert second is not None, (
        f"an iterator parked after the last record of an OPEN shard yielded nothing for "
        f"{budget:.0f}s after a second write to the same key"
    )
    assert second["dynamodb"]["NewImage"]["reading"] == {"N": "21"}, (
        f"the record after the parked position must be the second write, got "
        f"{second['dynamodb'].get('NewImage')!r}"
    )
    assert second["eventName"] == "MODIFY", f"second write recorded as {second['eventName']!r}"
    assert int(second["dynamodb"]["SequenceNumber"]) > int(first_seq), (
        f"a later record on an open shard must carry a higher sequence number; "
        f"{second['dynamodb']['SequenceNumber']!r} is not above {first_seq!r}"
    )

    after = _ranges(streams, stream_arn)
    assert after.get(shard, {}).get("StartingSequenceNumber") == start, (
        f"the shard's StartingSequenceNumber moved from {start!r} to "
        f"{after.get(shard, {}).get('StartingSequenceNumber')!r}"
    )
    assert shard in after and "EndingSequenceNumber" not in after[shard], (
        f"the shard is still open after taking the second write, so it must still have no "
        f"EndingSequenceNumber; its range is {after.get(shard)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
