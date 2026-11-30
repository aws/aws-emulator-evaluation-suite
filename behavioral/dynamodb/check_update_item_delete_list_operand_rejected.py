"""update-item-delete-list-operand-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-delete-list-operand-rejected"
GROUP = "negative-classes"
SERVICES = ["dynamodb"]

_LIST_OPERAND = (
    "ValidationException",
    "1 validation error detected: Invalid UpdateExpression: Incorrect operand type for "
    "operator or function; operator: DELETE, operand type: LIST, typeSet: ALLOWED_FOR_DELETE_OPERAND",
)
_STORED_LIST = ("ValidationException", "An operand in the update expression has an incorrect data type")


def _drop(undo, *absent_codes):
    """A teardown that tolerates only the resource's own not-found codes."""
    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise
    return go


def _refused_with(fn) -> tuple:
    """Return (code, message) of the refusal; raise if ``fn`` succeeds."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, got a successful reply {reply!r}")


def _table_ready(ddb, ctx, name: str) -> None:
    left = ctx.time_left()
    stop = time.monotonic() + max(30.0, (left if left is not None else 180.0) - 60.0)
    while ddb.describe_table(TableName=name)["Table"]["TableStatus"] != "ACTIVE":
        if time.monotonic() > stop:
            raise AssertionError(f"table {name} never reached ACTIVE")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateItem DELETE takes only a set: a list operand is refused, as is a set aimed at a stored
    list, and neither changes the item; a same-typed set operand removes exactly its members.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-behav-ddb-del-list-")
    ddb.create_table(
        TableName=name,
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_drop(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    _table_ready(ddb, ctx, name)

    key = {"sku": {"S": "lamp-31"}}
    finishes = ["brass", "chrome", "matte"]
    trail = [{"S": "brass"}, {"S": "chrome"}]
    ddb.put_item(TableName=name, Item={**key, "finishes": {"SS": finishes}, "trail": {"L": trail}})

    def fetch() -> dict:
        return ddb.get_item(TableName=name, Key=key, ConsistentRead=True)["Item"]

    got = _refused_with(lambda: ddb.update_item(
        TableName=name, Key=key, UpdateExpression="DELETE finishes :gone",
        ExpressionAttributeValues={":gone": {"L": [{"S": "brass"}]}},
    ))
    assert got == _LIST_OPERAND, f"DELETE with a list operand answered {got!r}"

    got = _refused_with(lambda: ddb.update_item(
        TableName=name, Key=key, UpdateExpression="DELETE trail :gone",
        ExpressionAttributeValues={":gone": {"SS": ["brass"]}},
    ))
    assert got == _STORED_LIST, f"DELETE of a string set from a stored list answered {got!r}"

    item = fetch()
    assert sorted(item["finishes"]["SS"]) == finishes and item["trail"] == {"L": trail}, (
        f"refused DELETEs changed the item to {item!r}"
    )

    # The legal neighbour: a string-set operand against the stored string set.
    ddb.update_item(
        TableName=name, Key=key, UpdateExpression="DELETE finishes :gone",
        ExpressionAttributeValues={":gone": {"SS": ["brass", "absent-finish"]}},
    )
    item = fetch()
    assert sorted(item["finishes"]["SS"]) == ["chrome", "matte"], (
        f"DELETE of a string set left finishes {item['finishes']!r}, expected chrome and matte"
    )
    assert item["trail"] == {"L": trail}, f"the set DELETE touched the list: {item['trail']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
