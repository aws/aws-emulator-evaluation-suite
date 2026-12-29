"""execute-statement-is-not-missing-holds-for-a-false-boolean."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-statement-is-not-missing-holds-for-a-false-boolean"
GROUP = "partiql"
SERVICES = ["dynamodb"]


def _delete_and_wait(ddb, name: str) -> None:
    """Delete table ``name`` and wait for its absence; a failure other than not-found raises."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _until_active(ddb, ctx, name: str) -> None:
    left = ctx.time_left()
    left = 240.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(180.0, left - 60.0))
    while True:
        current = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if current == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"table status was {current!r} when the wait ran out")
        time.sleep(2)


def _rejection(call) -> dict:
    """The error response ``call`` raises; a statement that applies fails the check."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response
    raise AssertionError(f"the statement was expected to fail its condition but applied: {result!r}")


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A PartiQL UPDATE whose WHERE says a BOOL attribute holding false IS NOT MISSING applies, since
    presence is not truthiness; on an item lacking it the UPDATE fails, and IS MISSING applies there.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-functions.missing.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-exs-bool-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "device", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "device", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _delete_and_wait(ddb, t))
    _until_active(ddb, ctx, table)

    ddb.put_item(
        TableName=table,
        Item={"device": {"S": "lamp"}, "muted": {"BOOL": False}, "version": {"N": "1"}},
    )
    ddb.put_item(TableName=table, Item={"device": {"S": "fan"}, "version": {"N": "1"}})

    def bump(device: str, clause: str):
        return ddb.execute_statement(
            Statement=f'UPDATE "{table}" SET "version" = "version" + 1 '
            f'WHERE "device" = ? AND "muted" {clause}',
            Parameters=[{"S": device}],
        )

    def version(device: str):
        item = ddb.get_item(TableName=table, Key={"device": {"S": device}}, ConsistentRead=True)
        return item.get("Item", {}).get("version")

    bump("lamp", "IS NOT MISSING")
    lamp = version("lamp")
    assert lamp == {"N": "2"}, f"IS NOT MISSING on a false BOOL left version at {lamp!r}"

    err = _rejection(lambda: bump("fan", "IS NOT MISSING"))["Error"]
    got = (err.get("Code"), err.get("Message"))
    expected = ("ConditionalCheckFailedException", "The conditional request failed")
    assert got == expected, f"IS NOT MISSING on an absent attribute answered {got!r}"
    fan = version("fan")
    assert fan == {"N": "1"}, f"the failed UPDATE still moved version to {fan!r}"

    bump("fan", "IS MISSING")
    fan = version("fan")
    assert fan == {"N": "2"}, f"IS MISSING on an absent attribute left version at {fan!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
