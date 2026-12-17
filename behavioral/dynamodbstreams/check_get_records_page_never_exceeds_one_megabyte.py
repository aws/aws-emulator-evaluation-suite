"""get-records-page-never-exceeds-one-megabyte."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-records-page-never-exceeds-one-megabyte"
GROUP = "limits"
SERVICES = ["dynamodbstreams"]

_ONE_MB = 1024 * 1024
_REVISIONS = 4
# Four revisions of this size total well over 1 MB; any three stay under it.
_BLOB_CHARS = 320_000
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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """GetRecords returns at most 1 MB of stream records per call even when Limit allows 1000, so
    four ~320 KB revisions never arrive in one page, yet chaining the iterator yields all four.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_streams_GetRecords.html
    """
    ddb = ctx.client("dynamodb")
    streams = ctx.client("dynamodbstreams")
    budget = 180.0

    table = ctx.unique_name("sim2real-behav-dbsmb-")
    created = ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "blob_id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "blob_id", "AttributeType": "S"}],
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

    key = {"blob_id": {"S": "large-payload"}}
    for rev in range(1, _REVISIONS + 1):
        filler = chr(ord("a") + rev) * _BLOB_CHARS
        ddb.put_item(TableName=table, Item={**key, "rev": {"N": str(rev)}, "body": {"S": filler}})

    pages: dict[str, list[list[dict]]] = {sid: [] for sid in shard_ids}
    cursors = {
        sid: streams.get_shard_iterator(
            StreamArn=stream_arn, ShardId=sid, ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
        for sid in shard_ids
    }
    deadline = time.monotonic() + budget
    while sum(len(p) for v in pages.values() for p in v) < _REVISIONS:
        if time.monotonic() > deadline:
            break
        # Once one shard holds records, only that shard is read on.
        found = [sid for sid in shard_ids if pages[sid]]
        progressed = False
        for sid in found or shard_ids:
            if not cursors[sid]:
                continue
            page = streams.get_records(ShardIterator=cursors[sid], Limit=1000)
            if page["Records"]:
                pages[sid].append(page["Records"])
                progressed = True
            cursors[sid] = page.get("NextShardIterator")
        if not progressed:
            time.sleep(2.0)

    holding = {sid: p for sid, p in pages.items() if p}
    assert len(holding) == 1, (
        f"every revision of one key must sit on one shard; shards holding records: "
        f"{len(holding)} of {len(shard_ids)}"
    )
    shard_pages = next(iter(holding.values()))
    revs = [int(r["dynamodb"]["NewImage"]["rev"]["N"]) for p in shard_pages for r in p]
    assert revs == list(range(1, _REVISIONS + 1)), (
        f"chaining NextShardIterator must yield every revision once, in write order; got {revs!r}"
    )
    for rec in (r for p in shard_pages for r in p):
        body = rec["dynamodb"]["NewImage"]["body"]["S"]
        rev = int(rec["dynamodb"]["NewImage"]["rev"]["N"])
        assert body == chr(ord("a") + rev) * _BLOB_CHARS, (
            f"revision {rev} carried a body of {len(body)} characters, not its written "
            f"{_BLOB_CHARS}-character value"
        )
    per_page = [len(p) for p in shard_pages]
    assert max(per_page) < _REVISIONS, (
        f"a page of {_REVISIONS} records of about {_BLOB_CHARS} bytes each exceeds 1 MB; "
        f"records per page were {per_page!r}"
    )
    sizes = [sum(r["dynamodb"]["SizeBytes"] for r in p) for p in shard_pages]
    assert all(s <= _ONE_MB for s in sizes), (
        f"every GetRecords page must hold at most {_ONE_MB} bytes of records; page sizes were "
        f"{sizes!r}"
    )
    assert all(r["dynamodb"]["SizeBytes"] > _BLOB_CHARS for p in shard_pages for r in p), (
        f"each record's SizeBytes must count its {_BLOB_CHARS}-character image; got "
        f"{[r['dynamodb']['SizeBytes'] for p in shard_pages for r in p]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
