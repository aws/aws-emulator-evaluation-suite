"""transact-get-items-attribute-name-value-length-bounds-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-get-items-attribute-name-value-length-bounds-rejected"
GROUP = "transactions"
SERVICES = ["dynamodb"]

_TABLE_GONE_WAIT_S = 120.0
_NAME_MAX = 65535


def _refusal(fn) -> tuple[str, str]:
    """Code and message of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {str(answer)[:200]}")


def _drop_table(ddb, name: str) -> None:
    """Delete the table and wait until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": int(_TABLE_GONE_WAIT_S / 2)}
    )


def _projected_get(ddb, table: str, key: dict, name: str) -> dict:
    """TransactGetItems of one Get that projects the attribute ``name`` through ``#col``."""
    return ddb.transact_get_items(TransactItems=[{"Get": {
        "TableName": table,
        "Key": key,
        "ProjectionExpression": "#col",
        "ExpressionAttributeNames": {"#col": name},
    }}])


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A TransactGetItems projection placeholder may stand for an attribute name of up to 65535
    characters and returns that attribute; one character longer is refused, and so is an empty name.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ServiceQuotas.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-tgnlen-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _drop_table(ddb, name))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    longest = "n" * (_NAME_MAX - 1) + "z"
    key = {"sku": {"S": "widget-9"}}
    ddb.put_item(TableName=table, Item={**key, longest: {"S": "far-end"}, "colour": {"S": "teal"}})

    at_limit = _projected_get(ddb, table, key, longest)["Responses"]
    assert len(at_limit) == 1, f"expected one response for one Get, got {len(at_limit)}"
    item = at_limit[0].get("Item")
    assert item is not None, "the Get at the 65535-character name returned no item"
    assert set(item) == {longest} and item[longest] == {"S": "far-end"}, (
        f"projecting the 65535-character name returned attributes of lengths "
        f"{sorted(len(k) for k in item)} with values {sorted(map(str, item.values()))}, "
        f"expected only that attribute with S 'far-end'"
    )

    over = longest + "z"
    code, message = _refusal(lambda: _projected_get(ddb, table, key, over))
    expected_over = (
        f"Attribute name is too large, must be less than {_NAME_MAX + 1} bytes for key #col"
    )
    assert (code, message) == ("ValidationException", expected_over), (
        f"a 65536-character name gave {(code, message[:400])!r}, expected "
        f"{('ValidationException', expected_over)!r}"
    )

    code, message = _refusal(lambda: _projected_get(ddb, table, key, ""))
    expected_empty = (
        "ExpressionAttributeNames contains invalid value: Empty attribute name for key #col"
    )
    assert (code, message) == ("ValidationException", expected_empty), (
        f"an empty attribute name gave {(code, message)!r}, expected "
        f"{('ValidationException', expected_empty)!r}"
    )

    neighbour = _projected_get(ddb, table, key, "colour")["Responses"][0].get("Item")
    assert neighbour == {"colour": {"S": "teal"}}, (
        f"projecting a short name through the same placeholder returned {neighbour!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
