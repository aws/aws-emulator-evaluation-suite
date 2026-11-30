"""execute-transaction-on-large-item-throttled-at-one-wcu-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-transaction-on-large-item-throttled-at-one-wcu-rejected"
GROUP = "capacity"
SERVICES = ["dynamodb"]

_PADDING = "z" * 380_000
# A transactional write is billed twice: once to prepare and once to commit.
_TXN_WCU = 744.0
_MAX_TRANSACTIONS = 8
_THROTTLED = (
    "The level of configured provisioned throughput for the table was exceeded. "
    "Consider increasing your provisioning level with the UpdateTable API."
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _increment(ddb, table: str, key: str):
    statement = f'UPDATE "{table}" SET bumps = bumps + ? WHERE pk = ?'
    return ddb.execute_transaction(
        TransactStatements=[{"Statement": statement, "Parameters": [{"N": "1"}, {"S": key}]}],
        ReturnConsumedCapacity="TOTAL",
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A PartiQL transaction on a large item bills twice its size, so on a 1-WCU table it is soon
    refused with ProvisionedThroughputExceededException naming the table, and the refused
    transaction leaves the stored counter at the number of committed transactions.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/transaction-apis.html
    """
    once = ctx.client("dynamodb", config=Config(retries={"total_max_attempts": 1}))
    ddb = ctx.client("dynamodb")

    table = ctx.unique_name("sim2real-etwcu-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PROVISIONED",
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    ddb.put_item(TableName=table, Item={"pk": {"S": "light"}, "bumps": {"N": "0"}})
    # Legal neighbour: the same transaction on a small item costs two units and commits.
    light = _increment(once, table, "light")
    light_units = [c["CapacityUnits"] for c in light["ConsumedCapacity"]]
    assert light_units == [2.0], f"a transaction on a small item was billed {light_units!r}"

    ddb.put_item(
        TableName=table, Item={"pk": {"S": "heavy"}, "bumps": {"N": "0"}, "pad": {"S": _PADDING}}
    )

    committed = 0
    refusal = None
    for _ in range(_MAX_TRANSACTIONS):
        try:
            resp = _increment(once, table, "heavy")
        except ClientError as exc:
            refusal = exc.response
            break
        committed += 1
        units = [c["CapacityUnits"] for c in resp["ConsumedCapacity"]]
        assert units == [_TXN_WCU], (
            f"transaction {committed} on the large item was billed {units!r}, expected [{_TXN_WCU}]"
        )

    assert committed >= 1, (
        "the first transaction on the ~372 KB item was refused on a fresh 1-WCU table, so its "
        f"billed size was never returned: {refusal!r}"
    )
    assert refusal is not None, (
        f"all {_MAX_TRANSACTIONS} transactions on a ~372 KB item committed against a table "
        "provisioned at 1 WCU"
    )
    error = refusal["Error"]
    assert error["Code"] == "ProvisionedThroughputExceededException", (
        f"the over-capacity transaction was refused with {error['Code']!r}: {error.get('Message')!r}"
        f", reasons {refusal.get('CancellationReasons')!r}"
    )
    assert error["Message"] == _THROTTLED, f"the refusal message was {error['Message']!r}"
    reasons = [(r.get("reason"), r.get("resource")) for r in refusal.get("ThrottlingReasons", [])]
    assert reasons == [("TableWriteProvisionedThroughputExceeded", table_arn)], (
        f"ThrottlingReasons were {[r for r, _ in reasons]!r} naming "
        f"{sum(1 for _, a in reasons if a == table_arn)} of {len(reasons)} entries as this table; "
        "expected one TableWriteProvisionedThroughputExceeded entry for the table"
    )

    heavy = ddb.get_item(
        TableName=table, Key={"pk": {"S": "heavy"}}, ConsistentRead=True,
        ProjectionExpression="bumps",
    )["Item"]
    assert heavy["bumps"] == {"N": str(committed)}, (
        f"the large item's counter is {heavy['bumps']!r} after {committed} committed "
        "transactions and one refused; a refused transaction must apply nothing"
    )
    light_now = ddb.get_item(TableName=table, Key={"pk": {"S": "light"}}, ConsistentRead=True)["Item"]
    assert light_now["bumps"] == {"N": "1"}, (
        f"the small item's counter is {light_now['bumps']!r}, expected 1"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
