"""put-item-replacing-an-item-streams-the-dropped-attributes-only-in-the-old-image."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-item-replacing-an-item-streams-the-dropped-attributes-only-in-the-old-image"
GROUP = "data-plane"
SERVICES = ["dynamodb"]


@tags("axis:happy-path", "concern:data-plane", "concern:eventing", "plane:data", "dp:api", "cap:c2")
def run(ctx) -> None:
    """A PutItem over an existing key replaces the whole item: its MODIFY's OldImage keeps the dropped attributes, NewImage lacks them.

    An UpdateItem REMOVE streams the same way, so a consumer diffing images sees every deletion.
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Streams.html
    """
    ddb = ctx.client("dynamodb")
    t = _stream_table(ctx, "NEW_AND_OLD_IMAGES")
    key = {"id": {"S": "reg-req-replace-001"}}
    v1 = {**key, "state": {"S": "BUFFER"}, "owner": {"S": "Flint"},
          "buffer_expires_at": {"N": "1700000300"}}
    v2 = {**key, "state": {"S": "IN_PROGRESS"}}
    v3 = {**key, "note": {"S": "requeued"}}

    ddb.put_item(TableName=t["name"], Item=v1)
    ddb.put_item(TableName=t["name"], Item=v2)
    stored = ddb.get_item(TableName=t["name"], Key=key, ConsistentRead=True)["Item"]
    assert stored == v2, (
        f"GetItem after the replacing PutItem returned {stored!r}, expected exactly {v2!r}: a "
        f"PutItem replaces the item, it does not merge attributes")
    ddb.update_item(TableName=t["name"], Key=key, UpdateExpression="REMOVE #s SET note = :n",
                    ExpressionAttributeNames={"#s": "state"},
                    ExpressionAttributeValues={":n": {"S": "requeued"}})
    stored = ddb.get_item(TableName=t["name"], Key=key, ConsistentRead=True)["Item"]
    assert stored == v3, f"GetItem after the REMOVE update returned {stored!r}, expected {v3!r}"

    recs = _stream_records(ctx, t["stream"], 3)
    names = [r["eventName"] for r in recs]
    assert names == ["INSERT", "MODIFY", "MODIFY"], (
        f"a put, a replacing put and an update must stream INSERT, MODIFY, MODIFY; got {names!r}")
    ins, put, upd = (r["dynamodb"] for r in recs)
    assert ins["NewImage"] == v1 and "OldImage" not in ins, (
        f"the INSERT carries NewImage {ins.get('NewImage')!r} OldImage {ins.get('OldImage')!r}")
    assert put["OldImage"] == v1, (
        f"the replacing PutItem's OldImage is {put.get('OldImage')!r}, expected the whole prior "
        f"item {v1!r} including the attributes the new item drops")
    assert put["NewImage"] == v2, (
        f"the replacing PutItem's NewImage is {put.get('NewImage')!r}, expected exactly {v2!r}")
    assert upd["OldImage"] == v2 and upd["NewImage"] == v3, (
        f"the REMOVE update streams OldImage {upd.get('OldImage')!r} NewImage "
        f"{upd.get('NewImage')!r}, expected {v2!r} then {v3!r}")
    for r in recs:
        assert r["dynamodb"]["Keys"] == key, (
            f"the {r['eventName']} record carries Keys {r['dynamodb'].get('Keys')!r}")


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
