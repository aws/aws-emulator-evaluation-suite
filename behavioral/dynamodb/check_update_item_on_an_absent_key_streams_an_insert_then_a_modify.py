"""update-item-on-an-absent-key-streams-an-insert-then-a-modify."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-on-an-absent-key-streams-an-insert-then-a-modify"
GROUP = "data-plane"
SERVICES = ["dynamodb"]


@tags("axis:happy-path", "concern:data-plane", "concern:eventing", "plane:data", "dp:api", "cap:c2")
def run(ctx) -> None:
    """An UpdateItem that creates the item streams an INSERT, not a MODIFY; the next update streams the MODIFY.

    A consumer keyed on eventName treats an upsert as a creation, with ADD counting from zero.
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Streams.html
    """
    ddb = ctx.client("dynamodb")
    t = _stream_table(ctx, "NEW_IMAGE")
    key = {"id": {"S": "bat-req-upsert-001"}}

    created = ddb.update_item(
        TableName=t["name"], Key=key, UpdateExpression="SET #s = :s ADD attempts :one",
        ExpressionAttributeNames={"#s": "state"},
        ExpressionAttributeValues={":s": {"S": "BUFFER"}, ":one": {"N": "1"}},
        ReturnValues="ALL_OLD")
    assert "Attributes" not in created, (
        f"ALL_OLD on an update that created the item returned {created.get('Attributes')!r}; "
        f"there was no prior item")
    ddb.update_item(
        TableName=t["name"], Key=key, UpdateExpression="SET #s = :s ADD attempts :one",
        ExpressionAttributeNames={"#s": "state"},
        ExpressionAttributeValues={":s": {"S": "IN_PROGRESS"}, ":one": {"N": "1"}})

    first = {**key, "state": {"S": "BUFFER"}, "attempts": {"N": "1"}}
    second = {**key, "state": {"S": "IN_PROGRESS"}, "attempts": {"N": "2"}}
    stored = ddb.get_item(TableName=t["name"], Key=key, ConsistentRead=True)["Item"]
    assert stored == second, f"GetItem after both updates returned {stored!r}, expected {second!r}"

    recs = _stream_records(ctx, t["stream"], 2)
    names = [r["eventName"] for r in recs]
    assert names == ["INSERT", "MODIFY"], (
        f"an UpdateItem that creates the item must stream INSERT, the next one MODIFY; got {names!r}")
    ins, mod = (r["dynamodb"] for r in recs)
    assert ins["NewImage"] == first, (
        f"the INSERT's NewImage is {ins.get('NewImage')!r}, expected {first!r}")
    assert mod["NewImage"] == second, (
        f"the MODIFY's NewImage is {mod.get('NewImage')!r}, expected {second!r}")
    for r in recs:
        img = r["dynamodb"]
        assert "OldImage" not in img, (
            f"a NEW_IMAGE stream's {r['eventName']} record carries OldImage {img.get('OldImage')!r}")
        assert img["Keys"] == key, f"the {r['eventName']} record carries Keys {img.get('Keys')!r}"


# ===== helpers =====
#: Stream records for a fresh table are polled to the condition within this deadline.
_DELIVERY_DEADLINE_S = 240


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except the resource's not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _stream_table(ctx, view: str) -> dict:
    """A PAY_PER_REQUEST table keyed by `id` with a stream of the given view type, ACTIVE."""
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-ddbstrm-")
    ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        StreamSpecification={"StreamEnabled": True, "StreamViewType": view},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 250})
    desc = ddb.describe_table(TableName=name)["Table"]
    return {"name": name, "stream": desc["LatestStreamArn"]}


def _stream_records(ctx, stream_arn: str, want: int) -> list[dict]:
    """Every record on the stream from TRIM_HORIZON, polled until at least `want` have arrived."""
    st = ctx.client("dynamodbstreams")
    deadline = time.monotonic() + _DELIVERY_DEADLINE_S
    while True:
        shards, kw = [], {"StreamArn": stream_arn}
        while True:
            desc = st.describe_stream(**kw)["StreamDescription"]
            shards += desc.get("Shards") or []
            if not desc.get("LastEvaluatedShardId"):
                break
            kw["ExclusiveStartShardId"] = desc["LastEvaluatedShardId"]
        records: list[dict] = []
        for shard in shards:
            it = st.get_shard_iterator(StreamArn=stream_arn, ShardId=shard["ShardId"],
                                       ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
            for _ in range(20):
                page = st.get_records(ShardIterator=it)
                records += page.get("Records") or []
                it = page.get("NextShardIterator")
                if not it or not page.get("Records"):
                    break
        if len(records) >= want:
            return sorted(records, key=lambda r: int(r["dynamodb"]["SequenceNumber"]))
        assert time.monotonic() < deadline, (
            f"{len(records)} of {want} records on the stream after {_DELIVERY_DEADLINE_S}s")
        time.sleep(3)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
