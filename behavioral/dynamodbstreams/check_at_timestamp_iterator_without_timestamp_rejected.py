"""at-timestamp-iterator-without-timestamp-rejected."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "at-timestamp-iterator-without-timestamp-rejected"
GROUP = "iterators"
SERVICES = ["dynamodbstreams"]

_SETTLED = ("ENABLED", "DISABLED")
_MISSING_TIMESTAMP = (
    "One or more parameter values were invalid: "
    "Valid timestamp must be provided when the iterator type is AT_TIMESTAMP"
)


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


def _first_record(streams, iterator: str, budget_s: float):
    """The first record an iterator chain yields within ``budget_s``, else None."""
    deadline = time.monotonic() + budget_s
    while iterator:
        page = streams.get_records(ShardIterator=iterator)
        if page["Records"]:
            return page["Records"][0]
        iterator = page.get("NextShardIterator")
        if time.monotonic() > deadline:
            return None
        time.sleep(1.0)
    return None


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetShardIterator with type AT_TIMESTAMP and no Timestamp is refused with a ValidationException,
    while the same request carrying a past Timestamp mints an iterator that reads the shard.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_streams_GetShardIterator.html
    """
    ddb = ctx.client("dynamodb")
    streams = ctx.client("dynamodbstreams")
    budget = 180.0

    table = ctx.unique_name("sim2real-behav-dbsnots-")
    created = ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "ticket", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "ticket", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        StreamSpecification={"StreamEnabled": True, "StreamViewType": "KEYS_ONLY"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    stream_arn = created["TableDescription"]["LatestStreamArn"]
    ctx.on_cleanup(lambda: _drop_table_when_settled(ddb, streams, table, stream_arn))
    assert isinstance(stream_arn, str) and f":table/{table}/stream/" in stream_arn, (
        f"CreateTable must return the new stream's ARN under the table, got {stream_arn!r}"
    )
    shard_ids = _ready_shards(streams, stream_arn, budget)
    ddb.put_item(TableName=table, Item={"ticket": {"S": "ticket-42"}})

    # Positive control: the legal neighbour, AT_TIMESTAMP with a Timestamp, reads the write.
    an_hour_ago = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1)
    found = None
    for _round in range(3):
        for sid in shard_ids:
            it = streams.get_shard_iterator(
                StreamArn=stream_arn, ShardId=sid, ShardIteratorType="AT_TIMESTAMP",
                Timestamp=an_hour_ago)["ShardIterator"]
            rec = _first_record(streams, it, 4.0)
            if rec is not None:
                found = (sid, rec)
                break
        if found:
            break
    assert found is not None, (
        f"an AT_TIMESTAMP iterator from an hour ago read no record from any of the "
        f"{len(shard_ids)} shards after a write"
    )
    shard, rec = found
    assert rec["dynamodb"]["Keys"] == {"ticket": {"S": "ticket-42"}}, rec["dynamodb"]

    got = _refusal(lambda: streams.get_shard_iterator(
        StreamArn=stream_arn, ShardId=shard, ShardIteratorType="AT_TIMESTAMP"))
    assert got == ("ValidationException", _MISSING_TIMESTAMP), (
        f"AT_TIMESTAMP without a Timestamp must be refused as "
        f"{('ValidationException', _MISSING_TIMESTAMP)!r}, got {got!r}"
    )

    # The identical request with its Timestamp restored is accepted on the same shard.
    again = streams.get_shard_iterator(
        StreamArn=stream_arn, ShardId=shard, ShardIteratorType="AT_TIMESTAMP",
        Timestamp=an_hour_ago)["ShardIterator"]
    reread = _first_record(streams, again, budget)
    assert reread is not None and reread["dynamodb"]["SequenceNumber"] == rec["dynamodb"]["SequenceNumber"], (
        f"after the refusal, AT_TIMESTAMP with its Timestamp must read the same first record; got "
        f"{None if reread is None else reread['dynamodb'].get('SequenceNumber')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
