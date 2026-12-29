"""execute-transaction-attribute-type-mismatch-on-number-set-cancels-both-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-transaction-attribute-type-mismatch-on-number-set-cancels-both-rejected"
GROUP = "partiql"
SERVICES = ["dynamodb"]


def _drop_table(ddb, name: str) -> None:
    """Delete ``name`` and wait for it to be gone; any failure but not-found raises."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _ready(ddb, ctx, name: str) -> None:
    left = ctx.time_left()
    left = 240.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(180.0, left - 60.0))
    while True:
        state = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if state == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"table stayed {state!r} instead of becoming ACTIVE")
        time.sleep(2)


def _refused(call) -> dict:
    """The error response ``call`` raises; a call that goes through fails, quoting its result."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response
    raise AssertionError(f"the transaction was expected to be cancelled but committed: {result!r}")


def _mark(table: str, sensor: str, kind: str) -> dict:
    return {
        "Statement": f'UPDATE "{table}" SET "checked" = true '
        f'WHERE "sensor" = ? AND attribute_type("readings", ?)',
        "Parameters": [{"S": sensor}, {"S": kind}],
    }


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """In ExecuteTransaction, attribute_type(path, 'SS') is false on a Number Set, so that statement
    fails with ConditionalCheckFailed and cancels its true 'NS' sibling; with 'NS' on both, both apply.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-functions.attribute_type.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-reference.multiplestatements.transactions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-etx-ns-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "sensor", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "sensor", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    _ready(ddb, ctx, table)

    seeded = {
        "north": {"sensor": {"S": "north"}, "readings": {"NS": ["4", "-1.5"]}},
        "south": {"sensor": {"S": "south"}, "readings": {"NS": ["9"]}},
    }
    for item in seeded.values():
        ddb.put_item(TableName=table, Item=item)

    response = _refused(
        lambda: ddb.execute_transaction(
            TransactStatements=[_mark(table, "north", "NS"), _mark(table, "south", "SS")]
        )
    )
    err = response["Error"]
    expected = (
        "TransactionCanceledException",
        "Transaction cancelled, please refer cancellation reasons for specific reasons "
        "[None, ConditionalCheckFailed]",
    )
    got = (err.get("Code"), err.get("Message"))
    assert got == expected, f"the mixed transaction answered {got!r}, expected {expected!r}"
    reasons = [(r.get("Code"), r.get("Message")) for r in response.get("CancellationReasons", [])]
    assert reasons == [("None", None), ("ConditionalCheckFailed", "The conditional request failed")], (
        f"cancellation reasons were {reasons!r}"
    )

    def read(sensor: str) -> dict:
        return ddb.get_item(
            TableName=table, Key={"sensor": {"S": sensor}}, ConsistentRead=True
        ).get("Item", {})

    for sensor, item in seeded.items():
        now = read(sensor)
        assert "checked" not in now, (
            f"the cancelled transaction still wrote 'checked' on {sensor!r}: {now!r}"
        )
        stored = {float(v) for v in now.get("readings", {}).get("NS", [])}
        want = {float(v) for v in item["readings"]["NS"]}
        assert stored == want, f"{sensor!r} readings changed to {now.get('readings')!r}"

    ddb.execute_transaction(
        TransactStatements=[_mark(table, "north", "NS"), _mark(table, "south", "NS")]
    )
    for sensor in seeded:
        now = read(sensor)
        assert now.get("checked") == {"BOOL": True}, (
            f"attribute_type(readings, 'NS') on {sensor!r} did not apply: {now!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
