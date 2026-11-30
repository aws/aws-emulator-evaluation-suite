"""update-item-condition-contains-number-set-member-by-value."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-contains-number-set-member-by-value"
GROUP = "condition-expressions"
SERVICES = ["dynamodb"]

_FAILED = ("ConditionalCheckFailedException", "The conditional request failed")


def _teardown(undo, *not_found):
    """Run ``undo``; a code outside ``not_found`` raises so a leak is reported."""
    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise
    return go


def _refusal(fn) -> tuple:
    """(code, message) ``fn`` was refused with; its success raises."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the conditional write was expected to fail but returned {out!r}")


def _await_active(ddb, ctx, table: str) -> None:
    left = ctx.time_left()
    end = time.monotonic() + max(30.0, (left if left is not None else 180.0) - 60.0)
    while ddb.describe_table(TableName=table)["Table"]["TableStatus"] != "ACTIVE":
        if time.monotonic() > end:
            raise AssertionError(f"table {table} did not become ACTIVE")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """contains(numberSet, :n) in an UpdateItem condition matches a member by numeric value,
    whatever its spelling; a non-member or a string of the same digits fails the condition.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-ddb-ns-contains-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "boot", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "boot", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    _await_active(ddb, ctx, table)

    key = {"boot": {"S": "trail-runner"}}
    ddb.put_item(TableName=table, Item={**key, "sizes": {"NS": ["8", "10.5", "12"]},
                                        "matches": {"N": "0"}})

    def bump_if_contains(value: dict):
        return ddb.update_item(
            TableName=table, Key=key, UpdateExpression="ADD matches :one",
            ConditionExpression="contains(sizes, :probe)",
            ExpressionAttributeValues={":probe": value, ":one": {"N": "1"}},
            ReturnValues="UPDATED_NEW",
        )

    def matches() -> dict:
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]["matches"]

    out = bump_if_contains({"N": "10.50"})
    assert out["Attributes"] == {"matches": {"N": "1"}}, (
        f"contains with 10.50 against member 10.5 returned {out['Attributes']!r}"
    )

    out = bump_if_contains({"N": "8"})
    assert out["Attributes"] == {"matches": {"N": "2"}}, f"contains with member 8 returned {out!r}"

    got = _refusal(lambda: bump_if_contains({"N": "11"}))
    assert got == _FAILED, f"contains with non-member 11 answered {got!r}"

    got = _refusal(lambda: bump_if_contains({"S": "12"}))
    assert got == _FAILED, f"contains with the string '12' against a number set answered {got!r}"

    assert matches() == {"N": "2"}, f"matches after the failed conditions is {matches()!r}"

    ddb.update_item(TableName=table, Key=key, UpdateExpression="ADD sizes :more",
                    ExpressionAttributeValues={":more": {"NS": ["11"]}})
    out = bump_if_contains({"N": "11"})
    assert out["Attributes"] == {"matches": {"N": "3"}}, (
        f"contains 11 after adding it to the set returned {out['Attributes']!r}"
    )

    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    sizes = sorted(float(n) for n in item["sizes"]["NS"])
    assert sizes == [8.0, 10.5, 11.0, 12.0] and item["matches"] == {"N": "3"}, (
        f"final item is {item!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
