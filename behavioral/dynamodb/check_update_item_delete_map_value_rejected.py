"""update-item-delete-map-value-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-delete-map-value-rejected"
GROUP = "update-expression"
SERVICES = ["dynamodb"]

_DELETE_MAP = (
    "ValidationException",
    "1 validation error detected: Invalid UpdateExpression: Incorrect operand type for operator "
    "or function; operator: DELETE, operand type: MAP, typeSet: ALLOWED_FOR_DELETE_OPERAND",
)


def _rejection(fn) -> tuple[str, str]:
    """(code, message) of the ClientError from ``fn``; an applied update raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the update applied and returned {result!r}")


def _delete_table_and_wait(ddb, table: str) -> None:
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """DELETE with a Map value is refused as a wrong operand type, against a stored Number Set and a
    stored Map, and leaves the item as it was; a Number Set value removes its numbers from the set.
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-delmap-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _delete_table_and_wait(ddb, t))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    key = {"sku": {"S": "widget-7"}}
    seed = {
        **key,
        "sizes": {"NS": ["4", "8", "15"]},
        "dims": {"M": {"w": {"N": "3"}, "h": {"N": "9"}}},
    }
    ddb.put_item(TableName=table, Item=seed)
    as_map = {"M": {"w": {"N": "3"}}}

    def delete(path: str, value: dict):
        return lambda: ddb.update_item(
            TableName=table, Key=key, UpdateExpression=f"DELETE {path} :drop",
            ExpressionAttributeValues={":drop": value}, ReturnValues="ALL_NEW",
        )

    got = _rejection(delete("sizes", as_map))
    assert got == _DELETE_MAP, f"DELETE of a Map value from a Number Set answered {got!r}"
    got = _rejection(delete("dims", as_map))
    assert got == _DELETE_MAP, f"DELETE of a Map value from a stored Map answered {got!r}"

    kept = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert kept["dims"] == seed["dims"], f"the refused DELETE changed dims to {kept['dims']!r}"
    assert sorted(kept["sizes"]["NS"], key=int) == ["4", "8", "15"], (
        f"the refused DELETE changed sizes to {kept['sizes']!r}"
    )
    assert set(kept) == set(seed), f"the refused DELETE left attributes {sorted(kept)!r}"

    # The legal neighbour: a Number Set value subtracts its numbers, by numeric value.
    after = delete("sizes", {"NS": ["8.0"]})()["Attributes"]
    assert sorted(after["sizes"]["NS"], key=int) == ["4", "15"], (
        f"DELETE of a Number Set value returned sizes={after.get('sizes')!r}"
    )
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert sorted(final["sizes"]["NS"], key=int) == ["4", "15"], f"sizes read back {final['sizes']!r}"
    assert final["dims"] == seed["dims"], f"dims read back {final['dims']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
