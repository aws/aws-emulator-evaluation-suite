"""partiql-transaction-failing-its-where-rejected-and-streams-no-insert."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "partiql-transaction-failing-its-where-rejected-and-streams-no-insert"
GROUP = "partiql"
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


def _wait_end(ctx, keep_s: float = 60.0) -> float:
    """Monotonic deadline for a wait, leaving ``keep_s`` of the runner's budget for cleanup."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    return time.monotonic() + max(20.0, left - keep_s)


def _delete_and_wait(ddb, name: str) -> None:
    """Issue DeleteTable and poll DescribeTable to not-found."""
    ddb.delete_table(TableName=name)
    for _ in range(90):
        try:
            ddb.describe_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"{name!r} was not deleted within 180 s")


def _ledger(ctx, ddb) -> tuple[str, str]:
    """An on-demand table keyed by ``acct`` with a NEW_IMAGE stream: (name, stream ARN)."""
    name = ctx.unique_name("sim2real-pqtx-")
    ddb.create_table(
        TableName=name,
        KeySchema=[{"AttributeName": "acct", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "acct", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        StreamSpecification={"StreamEnabled": True, "StreamViewType": "NEW_IMAGE"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda n=name: _delete_and_wait(ddb, n), "ResourceNotFoundException"))
    end = _wait_end(ctx)
    while True:
        info = ddb.describe_table(TableName=name)["Table"]
        if info["TableStatus"] == "ACTIVE" and info.get("LatestStreamArn"):
            return name, info["LatestStreamArn"]
        if time.monotonic() > end:
            raise AssertionError(f"table left in {info['TableStatus']!r} with no stream ARN")
        time.sleep(2)


def _records(streams, arn: str, enough, end: float) -> list[dict]:
    """Reads all shards from TRIM_HORIZON, continuing each shard's iterator, until ``enough``."""
    pos: dict[str, str | None] = {}
    seen: list[dict] = []
    while True:
        last = None
        while True:
            extra = {"ExclusiveStartShardId": last} if last else {}
            d = streams.describe_stream(StreamArn=arn, **extra)["StreamDescription"]
            for s in d["Shards"]:
                if s["ShardId"] not in pos:
                    pos[s["ShardId"]] = streams.get_shard_iterator(
                        StreamArn=arn, ShardId=s["ShardId"], ShardIteratorType="TRIM_HORIZON",
                    )["ShardIterator"]
            last = d.get("LastEvaluatedShardId")
            if not last:
                break
        for sid, it in list(pos.items()):
            if it:
                r = streams.get_records(ShardIterator=it)
                seen.extend(r["Records"])
                pos[sid] = r.get("NextShardIterator")
        if enough(seen):
            return seen
        if time.monotonic() > end:
            raise AssertionError(
                f"awaited records absent; stream has "
                f"{[(x['eventName'], x['dynamodb'].get('Keys')) for x in seen]!r}"
            )
        time.sleep(1)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An ExecuteTransaction whose UPDATE WHERE condition is false is refused with
    TransactionCanceledException; its INSERT stores and streams nothing, and the identical
    transaction succeeds once the condition holds.
    """
    ddb = ctx.client("dynamodb")
    streams = ctx.client("dynamodbstreams")
    table, arn = _ledger(ctx, ddb)

    src = {"acct": {"S": "src"}}
    dst = {"acct": {"S": "dst"}}
    ddb.put_item(TableName=table, Item={**src, "bal": {"N": "5"}})

    stmts = [
        {"Statement": f"INSERT INTO \"{table}\" VALUE {{'acct': ?, 'bal': ?}}",
         "Parameters": [{"S": "dst"}, {"N": "10"}]},
        {"Statement": f"UPDATE \"{table}\" SET bal = bal - ? WHERE acct = ? AND bal >= ?",
         "Parameters": [{"N": "10"}, {"S": "src"}, {"N": "10"}]},
    ]
    try:
        out = ddb.execute_transaction(TransactStatements=stmts)
    except ClientError as exc:
        err = exc.response
    else:
        raise AssertionError(f"the transaction with a false WHERE was accepted: {out!r}")
    pair = (err["Error"]["Code"], err["Error"]["Message"])
    assert pair == (
        "TransactionCanceledException",
        "Transaction cancelled, please refer cancellation reasons for specific reasons "
        "[None, ConditionalCheckFailed]",
    ), f"the refused transaction answered {pair!r}"
    codes = [c.get("Code") for c in err.get("CancellationReasons", [])]
    assert codes == ["None", "ConditionalCheckFailed"], (
        f"one cancellation reason per statement, in order, expected; got {codes!r}"
    )
    for key, want in ((dst, None), (src, {**src, "bal": {"N": "5"}})):
        held = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
        assert held == want, f"after the refusal {key!r} must hold {want!r}, found {held!r}"

    ddb.update_item(TableName=table, Key=src, UpdateExpression="SET bal = :b",
                    ExpressionAttributeValues={":b": {"N": "15"}})
    ddb.execute_transaction(TransactStatements=stmts)
    for key, want in ((dst, {**dst, "bal": {"N": "10"}}), (src, {**src, "bal": {"N": "5"}})):
        held = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
        assert held == want, f"after the accepted transaction {key!r} must hold {want!r}, got {held!r}"

    # One item's records keep write order, so a record of the refused INSERT would precede this.
    def _enough(rs):
        debited = [x for x in rs if x["dynamodb"].get("NewImage") == {**src, "bal": {"N": "5"}}]
        return any(x["dynamodb"].get("Keys") == dst for x in rs) and len(debited) >= 2

    recs = _records(streams, arn, _enough, _wait_end(ctx))
    dst_recs = [(x["eventName"], x["dynamodb"].get("NewImage"))
                for x in recs if x["dynamodb"].get("Keys") == dst]
    assert dst_recs == [("INSERT", {**dst, "bal": {"N": "10"}})], (
        f"the inserted item must stream once, from the accepted transaction; got {dst_recs!r}"
    )
    src_bals = [x["dynamodb"].get("NewImage", {}).get("bal")
                for x in recs if x["dynamodb"].get("Keys") == src]
    assert src_bals == [{"N": "5"}, {"N": "15"}, {"N": "5"}], (
        f"the source item must stream its put, the top-up and the accepted debit only; got "
        f"balances {src_bals!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
