"""transact-put-return-values-on-condition-failure-outside-enum-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-put-return-values-on-condition-failure-outside-enum-rejected"
GROUP = "transactions"
SERVICES = ["dynamodb"]

ORIGINAL = {"pk": {"S": "ledger-17"}, "state": {"S": "pending"}, "units": {"N": "4"}}


def _refusal(call):
    """``(code, message)`` from the ClientError ``call()`` raises, plus the raw response."""
    try:
        outcome = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response
    raise AssertionError(f"the request was accepted but should have been refused: {outcome!r}")


def _await_active(ddb, table, *, wait_s=180):
    """Poll DescribeTable until the table reports ACTIVE; raise once ``wait_s`` has passed."""
    deadline = time.monotonic() + wait_s
    while ddb.describe_table(TableName=table)["Table"]["TableStatus"] != "ACTIVE":
        if time.monotonic() > deadline:
            raise AssertionError(f"table not ACTIVE after {wait_s}s")
        time.sleep(2)


def _drop_table(ddb, table):
    """Delete the table and wait until it is gone; a missing table counts as gone."""
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    deadline = time.monotonic() + 240
    while True:
        try:
            ddb.describe_table(TableName=table)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("table still present 240s after DeleteTable")
        time.sleep(2)


def _put(table, item, condition, rv):
    return {
        "Put": {
            "TableName": table,
            "Item": item,
            "ConditionExpression": condition,
            "ReturnValuesOnConditionCheckFailure": rv,
        }
    }


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A transactional Put whose ReturnValuesOnConditionCheckFailure is outside {ALL_OLD, NONE} is
    refused with a validation error and writes nothing, while ALL_OLD returns the old item.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-txrv-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    _await_active(ddb, table)
    ddb.put_item(TableName=table, Item=ORIGINAL)

    replacement = {"pk": {"S": "ledger-17"}, "state": {"S": "settled"}, "units": {"N": "9"}}

    # Control: ALL_OLD on a failing condition hands back the stored item in the cancellation reason.
    code, _msg, resp = _refusal(
        lambda: ddb.transact_write_items(
            TransactItems=[_put(table, replacement, "attribute_not_exists(pk)", "ALL_OLD")]
        )
    )
    assert code == "TransactionCanceledException", f"ALL_OLD control: expected a cancellation, got {code!r}"
    reasons = resp["CancellationReasons"]
    assert len(reasons) == 1, f"expected one cancellation reason, got {reasons!r}"
    assert reasons[0]["Code"] == "ConditionalCheckFailed", f"reason was {reasons[0]!r}"
    assert reasons[0]["Item"] == ORIGINAL, (
        f"ALL_OLD returned {reasons[0].get('Item')!r}, expected the stored item {ORIGINAL!r}"
    )

    # The refused value: ALL_NEW is a valid ReturnValues for writes, but not for this member.
    code, msg, _resp = _refusal(
        lambda: ddb.transact_write_items(
            TransactItems=[_put(table, replacement, "attribute_exists(pk)", "ALL_NEW")]
        )
    )
    expected = (
        "ValidationException",
        "1 validation error detected: Value 'ALL_NEW' at "
        "'transactItems.1.member.put.returnValuesOnConditionCheckFailure' failed to satisfy "
        "constraint: Member must satisfy enum value set: [ALL_OLD, NONE]",
    )
    assert (code, msg) == expected, f"expected {expected!r}, got {(code, msg)!r}"

    stored = ddb.get_item(TableName=table, Key={"pk": ORIGINAL["pk"]}, ConsistentRead=True)
    assert stored.get("Item") == ORIGINAL, (
        f"a refused Put must leave the item untouched; it reads {stored.get('Item')!r}"
    )

    # Legal neighbour: the same Put with NONE and a satisfied condition is applied.
    ddb.transact_write_items(
        TransactItems=[_put(table, replacement, "attribute_exists(pk)", "NONE")]
    )
    stored = ddb.get_item(TableName=table, Key={"pk": ORIGINAL["pk"]}, ConsistentRead=True)
    assert stored.get("Item") == replacement, (
        f"the Put with NONE should have replaced the item; it reads {stored.get('Item')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
