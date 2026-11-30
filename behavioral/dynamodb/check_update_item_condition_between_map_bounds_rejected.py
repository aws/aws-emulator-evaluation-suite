"""update-item-condition-between-map-bounds-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-between-map-bounds-rejected"
GROUP = "negative-classes"
SERVICES = ["dynamodb"]

_BETWEEN_ON_MAP = (
    "ValidationException",
    "1 validation error detected: Invalid ConditionExpression: Incorrect operand type for "
    "operator or function; operator or function: BETWEEN, operand type: M",
)
_CONDITION_FALSE = ("ConditionalCheckFailedException", "The conditional request failed")


def _cleanup(undo, *gone_codes):
    """Run ``undo``; only the listed codes count as already deleted, anything else raises."""
    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise
    return go


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _until_active(ddb, ctx, table: str) -> None:
    left = ctx.time_left()
    deadline = time.monotonic() + max(30.0, (left if left is not None else 180.0) - 60.0)
    while True:
        status = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"table {table} still {status!r} when its wait ran out")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An UpdateItem condition `x BETWEEN :lo AND :hi` with a map bound is a ValidationException
    and writes nothing, while numeric bounds gate the write and a map-typed stored path just fails it.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-ddb-between-map-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_cleanup(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    _until_active(ddb, ctx, table)

    key = {"id": {"S": "gauge-7"}}
    shelf = {"M": {"row": {"N": "4"}, "bay": {"S": "east"}}}
    ddb.put_item(TableName=table, Item={**key, "reading": {"N": "42"}, "shelf": shelf,
                                        "stamp": {"S": "initial"}})

    def stamp_if(condition: str, values: dict, stamp: str):
        return ddb.update_item(
            TableName=table, Key=key, UpdateExpression="SET stamp = :stamp",
            ConditionExpression=condition,
            ExpressionAttributeValues={**values, ":stamp": {"S": stamp}},
        )

    def stored() -> dict:
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]

    # The legal neighbour: numeric bounds around the stored number let the write through.
    stamp_if("reading BETWEEN :lo AND :hi", {":lo": {"N": "10"}, ":hi": {"N": "90"}}, "in-range")
    seen = stored()
    assert seen["stamp"] == {"S": "in-range"}, f"numeric BETWEEN that holds left stamp {seen['stamp']!r}"

    # Numeric bounds that exclude the stored number fail the condition and leave the item alone.
    got = _refusal(lambda: stamp_if("reading BETWEEN :lo AND :hi",
                                    {":lo": {"N": "50"}, ":hi": {"N": "90"}}, "out-of-range"))
    assert got == _CONDITION_FALSE, f"numeric BETWEEN excluding 42 answered {got!r}"
    seen = stored()
    assert seen["stamp"] == {"S": "in-range"}, (
        f"a numeric BETWEEN that does not hold still wrote stamp {seen['stamp']!r}"
    )

    lo_map = {"M": {"floor": {"N": "10"}}}
    hi_map = {"M": {"ceiling": {"N": "90"}}}
    got = _refusal(lambda: stamp_if("reading BETWEEN :lo AND :hi",
                                    {":lo": lo_map, ":hi": hi_map}, "two-maps"))
    assert got == _BETWEEN_ON_MAP, f"BETWEEN with two map bounds answered {got!r}"

    got = _refusal(lambda: stamp_if("reading BETWEEN :lo AND :hi",
                                    {":lo": {"N": "10"}, ":hi": hi_map}, "upper-map"))
    assert got == _BETWEEN_ON_MAP, f"BETWEEN with a numeric lower and a map upper bound answered {got!r}"

    seen = stored()
    assert seen["stamp"] == {"S": "in-range"}, (
        f"a refused BETWEEN with a map bound still wrote stamp {seen['stamp']!r}"
    )

    # A stored map under numeric bounds is no type error: the condition is simply false.
    got = _refusal(lambda: stamp_if("shelf BETWEEN :lo AND :hi",
                                    {":lo": {"N": "0"}, ":hi": {"N": "100"}}, "map-path"))
    assert got == _CONDITION_FALSE, f"BETWEEN over the stored map path answered {got!r}"

    final = stored()
    assert final == {**key, "reading": {"N": "42"}, "shelf": shelf, "stamp": {"S": "in-range"}}, (
        f"item after the refused writes is {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
