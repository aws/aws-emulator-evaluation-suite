"""at-timestamp-before-trim-horizon-reads-from-oldest-record."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "at-timestamp-before-trim-horizon-reads-from-oldest-record"
GROUP = "iterators"
SERVICES = ["dynamodbstreams"]

_VERSIONS = ("alpha", "beta", "gamma")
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


def _follow(streams, iterator: str, want: int, budget_s: float) -> list[dict]:
    """Chain GetRecords from ``iterator`` until ``want`` records arrived or the shard ends."""
    got: list[dict] = []
    deadline = time.monotonic() + budget_s
    while iterator and len(got) < want:
        page = streams.get_records(ShardIterator=iterator)
        got.extend(page["Records"])
        iterator = page.get("NextShardIterator")
        if len(got) >= want or not iterator:
            break
        if time.monotonic() > deadline:
            break
        if not page["Records"]:
            time.sleep(1.0)
    return got


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An AT_TIMESTAMP iterator whose timestamp predates the stream's trim horizon starts at the
    oldest record, so it reads the very records a TRIM_HORIZON iterator on that shard reads.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_streams_GetShardIterator.html
    """
    ddb = ctx.client("dynamodb")
    streams = ctx.client("dynamodbstreams")
    budget = 180.0

    table = ctx.unique_name("sim2real-behav-dbsattime-")
    created = ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "doc", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "doc", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        StreamSpecification={"StreamEnabled": True, "StreamViewType": "NEW_IMAGE"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    stream_arn = created["TableDescription"]["LatestStreamArn"]
    ctx.on_cleanup(lambda: _drop_table_when_settled(ddb, streams, table, stream_arn))
    assert re.fullmatch(
        rf"arn:[^:]+:dynamodb:{re.escape(ctx.region)}:{ctx.account}:table/{re.escape(table)}"
        r"/stream/\S+", stream_arn or ""), f"LatestStreamArn has an unexpected form: {stream_arn!r}"

    shard_ids = _ready_shards(streams, stream_arn, budget)
    doc = {"doc": {"S": "revisioned-note"}}
    for version in _VERSIONS:
        ddb.put_item(TableName=table, Item={**doc, "rev": {"S": version}})

    horizon: dict[str, list[dict]] = {}
    for _round in range(5):
        if sum(len(v) for v in horizon.values()) >= len(_VERSIONS):
            break
        for sid in shard_ids:
            it = streams.get_shard_iterator(
                StreamArn=stream_arn, ShardId=sid, ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
            horizon[sid] = _follow(streams, it, len(_VERSIONS), 4.0)
    holding = {sid: recs for sid, recs in horizon.items() if recs}
    assert len(holding) == 1, (
        f"the {len(_VERSIONS)} writes to one key must sit on exactly one shard; per-shard counts "
        f"were {{{', '.join(f'{k[-8:]}: {len(v)}' for k, v in horizon.items())}}}"
    )
    shard, from_horizon = next(iter(holding.items()))
    revs = [r["dynamodb"]["NewImage"]["rev"]["S"] for r in from_horizon]
    assert revs == list(_VERSIONS), f"TRIM_HORIZON read {revs!r}, expected {list(_VERSIONS)!r}"

    # A day before the stream existed is older than any trim horizon this stream can have.
    long_ago = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)
    old_iter = streams.get_shard_iterator(
        StreamArn=stream_arn, ShardId=shard, ShardIteratorType="AT_TIMESTAMP",
        Timestamp=long_ago)["ShardIterator"]
    assert isinstance(old_iter, str) and 1 <= len(old_iter) <= 2048, (
        f"AT_TIMESTAMP must mint an iterator of 1-2048 characters, got length "
        f"{len(old_iter) if isinstance(old_iter, str) else old_iter!r}"
    )
    from_old = _follow(streams, old_iter, len(_VERSIONS), budget)
    old_revs = [r["dynamodb"]["NewImage"]["rev"]["S"] for r in from_old]
    assert old_revs == list(_VERSIONS), (
        f"an AT_TIMESTAMP iterator older than the trim horizon must start at the oldest record "
        f"and read every revision in order; expected {list(_VERSIONS)!r}, got {old_revs!r}"
    )
    want_seqs = [r["dynamodb"]["SequenceNumber"] for r in from_horizon]
    got_seqs = [r["dynamodb"]["SequenceNumber"] for r in from_old]
    assert got_seqs == want_seqs, (
        f"the AT_TIMESTAMP read must return the same records as TRIM_HORIZON; sequence numbers "
        f"{got_seqs!r} against {want_seqs!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
