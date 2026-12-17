"""execute-transaction-select-past-one-rcu-throttled-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-transaction-select-past-one-rcu-throttled-rejected"
GROUP = "capacity"
SERVICES = ["dynamodb"]

# About 370 KB; a transactional read is billed two units per 4 KB.
_HEFT = "w" * 378_000
_TXN_RCU = 186.0
_READ_TXN_CAP = 10
_OVER_CAPACITY = (
    "The level of configured provisioned throughput for the table was exceeded. "
    "Consider increasing your provisioning level with the UpdateTable API."
)


def _window(ctx, want: float) -> float:
    rest = ctx.time_left()
    return want if rest is None else max(10.0, min(want, rest - 30.0))


def _ready(ddb, table: str, billing: str, budget_s: float) -> None:
    """Poll until the table is ACTIVE with billing mode ``billing``."""
    stop = time.monotonic() + budget_s
    while True:
        desc = ddb.describe_table(TableName=table)["Table"]
        mode = desc.get("BillingModeSummary", {}).get("BillingMode", "PROVISIONED")
        if desc["TableStatus"] == "ACTIVE" and mode == billing:
            return
        if time.monotonic() > stop:
            raise AssertionError(
                f"table {desc['TableStatus']!r} in {mode!r} after {budget_s:.0f}s; wanted ACTIVE {billing!r}"
            )
        time.sleep(2)


def _gone(ddb, table: str, budget_s: float) -> None:
    """DeleteTable and poll until the table no longer describes."""
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    stop = time.monotonic() + budget_s
    while True:
        try:
            ddb.describe_table(TableName=table)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"table still described {budget_s:.0f}s after DeleteTable")
        time.sleep(2)


def _read_txn(client, table: str, pk: str) -> dict:
    return client.execute_transaction(
        TransactStatements=[{
            "Statement": f'SELECT pk, heft FROM "{table}" WHERE pk = ?',
            "Parameters": [{"S": pk}],
        }],
        ReturnConsumedCapacity="TOTAL",
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A read-only PartiQL transaction on a large item bills two read units per 4 KB, so on a 1-RCU
    table it is soon refused with ProvisionedThroughputExceededException; on demand it reads again.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/transaction-apis.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_ExecuteTransaction.html
    """
    ddb = ctx.client("dynamodb")
    # A single attempt per call, so the refusal is not retried away.
    bare = ctx.client("dynamodb", config=Config(retries={"total_max_attempts": 1}))
    table = ctx.unique_name("sim2real-etrcu-")

    out = ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PROVISIONED",
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _gone(ddb, t, _window(ctx, 120.0)))
    table_arn = out["TableDescription"]["TableArn"]
    _ready(ddb, table, "PROVISIONED", _window(ctx, 180.0))

    ddb.put_item(TableName=table, Item={"pk": {"S": "slim"}, "heft": {"S": "x"}})
    ddb.put_item(TableName=table, Item={"pk": {"S": "stout"}, "heft": {"S": _HEFT}})

    # Legal neighbour: the same read transaction on a small item costs two units and answers.
    slim = _read_txn(bare, table, "slim")
    assert slim["Responses"] == [{"Item": {"pk": {"S": "slim"}, "heft": {"S": "x"}}}], (
        f"the small read transaction returned {slim['Responses']!r}"
    )
    slim_units = [c["CapacityUnits"] for c in slim["ConsumedCapacity"]]
    assert slim_units == [2.0], f"the small read transaction was billed {slim_units!r}"

    committed = 0
    refusal = None
    for _ in range(_READ_TXN_CAP):
        try:
            resp = _read_txn(bare, table, "stout")
        except ClientError as exc:
            refusal = exc.response
            break
        committed += 1
        assert resp["Responses"] == [{"Item": {"pk": {"S": "stout"}, "heft": {"S": _HEFT}}}], (
            f"read transaction {committed} of the large item did not return the stored item"
        )
        units = [c["CapacityUnits"] for c in resp["ConsumedCapacity"]]
        assert units == [_TXN_RCU], f"read transaction {committed} was billed {units!r}, expected [{_TXN_RCU}]"
    assert refusal is not None, (
        f"{_READ_TXN_CAP} read transactions of a ~370 KB item all answered on a 1-RCU table"
    )
    err = refusal["Error"]
    got = (err.get("Code"), err.get("Message"))
    assert got == ("ProvisionedThroughputExceededException", _OVER_CAPACITY), (
        f"the over-capacity read transaction was refused with {got!r}; "
        f"CancellationReasons {refusal.get('CancellationReasons')!r}"
    )
    reasons = [(r.get("reason"), r.get("resource") == table_arn) for r in refusal.get("ThrottlingReasons") or []]
    assert reasons == [("TableReadProvisionedThroughputExceeded", True)], (
        f"ThrottlingReasons were {reasons!r} as (reason, names this table); expected one "
        "TableReadProvisionedThroughputExceeded entry for the table"
    )

    ddb.update_table(TableName=table, BillingMode="PAY_PER_REQUEST")
    _ready(ddb, table, "PAY_PER_REQUEST", _window(ctx, 300.0))
    again = _read_txn(bare, table, "stout")
    assert again["Responses"] == [{"Item": {"pk": {"S": "stout"}, "heft": {"S": _HEFT}}}], (
        "the same read transaction on the on-demand table did not return the stored item"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
