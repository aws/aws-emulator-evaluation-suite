"""cancelled-transaction-rejected-and-streams-no-record-for-its-put."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancelled-transaction-rejected-and-streams-no-record-for-its-put"
GROUP = "transactions"
SERVICES = ["dynamodb"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, reserve_s: float = 60.0) -> float:
    """A monotonic instant for a wait: what the runner leaves less a cleanup reserve."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    return time.monotonic() + max(20.0, left - reserve_s)


def _drop_table(ddb, name: str) -> None:
    """Delete the table and poll DescribeTable until it is gone."""
    ddb.delete_table(TableName=name)
    for _ in range(90):
        try:
            ddb.describe_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"table {name!r} was still listed 180 s after DeleteTable")


def _streamed_table(ctx, ddb) -> tuple[str, str]:
    """A fresh on-demand table streaming NEW_AND_OLD_IMAGES; returns its name and stream ARN."""
    name = ctx.unique_name("sim2real-txs-")
    ddb.create_table(
        TableName=name,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        StreamSpecification={"StreamEnabled": True, "StreamViewType": "NEW_AND_OLD_IMAGES"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda n=name: _drop_table(ddb, n), "ResourceNotFoundException"))
    end = _deadline(ctx)
    while True:
        table = ddb.describe_table(TableName=name)["Table"]
        if table["TableStatus"] == "ACTIVE" and table.get("LatestStreamArn"):
            return name, table["LatestStreamArn"]
        if time.monotonic() > end:
            raise AssertionError(f"table never became ACTIVE with a stream: {table['TableStatus']!r}")
        time.sleep(2)


class _Tail:
    """Reads every shard of one stream from its trim horizon, keeping each shard's iterator."""

    def __init__(self, streams, arn: str):
        self.streams, self.arn = streams, arn
        self.iterators: dict[str, str | None] = {}
        self.records: list[dict] = []

    def _shards(self) -> list[str]:
        ids, start = [], None
        while True:
            kw = {"StreamArn": self.arn, **({"ExclusiveStartShardId": start} if start else {})}
            desc = self.streams.describe_stream(**kw)["StreamDescription"]
            ids += [s["ShardId"] for s in desc["Shards"]]
            start = desc.get("LastEvaluatedShardId")
            if not start:
                return ids

    def poll(self) -> None:
        for shard in self._shards():
            if shard not in self.iterators:
                self.iterators[shard] = self.streams.get_shard_iterator(
                    StreamArn=self.arn, ShardId=shard, ShardIteratorType="TRIM_HORIZON",
                )["ShardIterator"]
        for shard, it in list(self.iterators.items()):
            if it is None:
                continue
            page = self.streams.get_records(ShardIterator=it)
            self.records += page["Records"]
            self.iterators[shard] = page.get("NextShardIterator")

    def wait_for(self, done, end: float) -> list[dict]:
        while True:
            self.poll()
            if done(self.records):
                return self.records
            if time.monotonic() > end:
                raise AssertionError(
                    f"the stream never showed the expected records; it holds "
                    f"{[(r['eventName'], r['dynamodb'].get('Keys')) for r in self.records]!r}"
                )
            time.sleep(1)


def _of(records: list[dict], key: dict) -> list[dict]:
    return [r for r in records if r["dynamodb"].get("Keys") == key]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A TransactWriteItems whose ConditionCheck fails is refused with TransactionCanceledException,
    stores nothing and streams no record for its Put; the same transaction succeeds once the
    condition holds, and only that Put reaches the stream.
    """
    ddb = ctx.client("dynamodb")
    streams = ctx.client("dynamodbstreams")
    table, arn = _streamed_table(ctx, ddb)
    tail = _Tail(streams, arn)

    gate = {"id": {"S": "gate"}}
    order = {"id": {"S": "order-17"}}
    ddb.put_item(TableName=table, Item={**gate, "state": {"S": "closed"}})
    placed = {**order, "qty": {"N": "3"}, "sku": {"S": "lamp"}}

    def _transact():
        return ddb.transact_write_items(TransactItems=[
            {"Put": {"TableName": table, "Item": placed}},
            {"ConditionCheck": {
                "TableName": table, "Key": gate,
                "ConditionExpression": "#s = :open",
                "ExpressionAttributeNames": {"#s": "state"},
                "ExpressionAttributeValues": {":open": {"S": "open"}},
            }},
        ])

    try:
        result = _transact()
    except ClientError as exc:
        err = exc.response
    else:
        raise AssertionError(f"the transaction against a closed gate succeeded: {result!r}")
    got = (err["Error"]["Code"], err["Error"]["Message"])
    assert got == (
        "TransactionCanceledException",
        "Transaction cancelled, please refer cancellation reasons for specific reasons "
        "[None, ConditionalCheckFailed]",
    ), f"the cancelled transaction answered {got!r}"
    reasons = [r.get("Code") for r in err.get("CancellationReasons", [])]
    assert reasons == ["None", "ConditionalCheckFailed"], (
        f"CancellationReasons must list one code per action in request order, got {reasons!r}"
    )
    stored = ddb.get_item(TableName=table, Key=order, ConsistentRead=True).get("Item")
    assert stored is None, f"the cancelled transaction's Put must store nothing, found {stored!r}"

    ddb.update_item(
        TableName=table, Key=gate, UpdateExpression="SET #s = :open",
        ExpressionAttributeNames={"#s": "state"},
        ExpressionAttributeValues={":open": {"S": "open"}},
    )
    _transact()
    stored = ddb.get_item(TableName=table, Key=order, ConsistentRead=True).get("Item")
    assert stored == placed, f"the accepted transaction must store {placed!r}, found {stored!r}"

    # Records of one item keep write order, so a record of the refused Put would precede this one.
    opened = {**gate, "state": {"S": "open"}}
    recs = tail.wait_for(
        lambda rs: _of(rs, order) and any(r["dynamodb"].get("NewImage") == opened
                                          for r in _of(rs, gate)),
        _deadline(ctx),
    )
    mine = _of(recs, order)
    assert [r["eventName"] for r in mine] == ["INSERT"], (
        f"the item must reach the stream once, as the accepted transaction's INSERT; got "
        f"{[(r['eventName'], r['dynamodb'].get('NewImage')) for r in mine]!r}"
    )
    assert mine[0]["dynamodb"].get("NewImage") == placed, (
        f"the INSERT's NewImage must be the transacted item, got {mine[0]['dynamodb'].get('NewImage')!r}"
    )
    assert "OldImage" not in mine[0]["dynamodb"], (
        f"an INSERT has no OldImage, got {mine[0]['dynamodb'].get('OldImage')!r}"
    )
    gate_names = [r["eventName"] for r in _of(recs, gate)]
    assert gate_names == ["INSERT", "MODIFY"], (
        f"the gate item's records must be its put and its update only (a ConditionCheck writes "
        f"nothing), got {gate_names!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
