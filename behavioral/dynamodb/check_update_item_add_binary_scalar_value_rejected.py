"""update-item-add-binary-scalar-value-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-add-binary-scalar-value-rejected"
GROUP = "update-expression"
SERVICES = ["dynamodb"]

_ADD_BINARY = (
    "ValidationException",
    "1 validation error detected: Invalid UpdateExpression: Incorrect operand type for operator "
    "or function; operator: ADD, operand type: Binary, typeSet: ALLOWED_FOR_ADD_OPERAND",
)


def _seconds_left(ctx, fallback: float = 300.0) -> float:
    left = ctx.time_left()
    return fallback if left is None else left


def _refused(call) -> tuple[str, str]:
    """(code, message) of the refusal; an accepted call raises with what it returned."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused but returned {out!r}")


def _drop(ddb, table: str, budget_s: float) -> None:
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": max(10, int(budget_s / 2))}
    )


def _sorted_blobs(attr: dict) -> list:
    assert set(attr) == {"BS"}, f"expected a binary set, got {attr!r}"
    return sorted(attr["BS"])


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """ADD with a Binary (B) value is refused as an operand of the wrong type, onto a stored B
    attribute and onto an absent one, and writes nothing; a Binary Set value is merged instead.
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-addb-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop(ddb, t, 120.0))
    ddb.get_waiter("table_exists").wait(
        TableName=table,
        WaiterConfig={"Delay": 2, "MaxAttempts": max(10, int((_seconds_left(ctx) - 120) / 2))},
    )

    key = {"pk": {"S": "blob-row"}}
    seed = {**key, "digest": {"B": b"\xa1\xb2"}, "parts": {"BS": [b"\x01"]}}
    ddb.put_item(TableName=table, Item=seed)

    def add(expr: str, values: dict):
        return lambda: ddb.update_item(
            TableName=table, Key=key, UpdateExpression=expr,
            ExpressionAttributeValues=values, ReturnValues="ALL_NEW",
        )

    got = _refused(add("ADD digest :blob", {":blob": {"B": b"\xc3"}}))
    assert got == _ADD_BINARY, f"ADD of a B value onto a stored B attribute answered {got!r}"
    got = _refused(add("ADD fresh :blob", {":blob": {"B": b"\xc3"}}))
    assert got == _ADD_BINARY, f"ADD of a B value onto an absent attribute answered {got!r}"
    got = _refused(add("ADD parts :blob", {":blob": {"B": b"\x02"}}))
    assert got == _ADD_BINARY, f"ADD of a B value onto a stored Binary Set answered {got!r}"

    held = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert held == seed, f"the refused ADD updates changed the item to {held!r}"

    # The legal neighbour: the same bytes wrapped in a Binary Set are merged or create the set.
    merged = add("ADD parts :blobs, fresh :blobs", {":blobs": {"BS": [b"\x02"]}})()["Attributes"]
    assert _sorted_blobs(merged["parts"]) == [b"\x01", b"\x02"], (
        f"ADD of a BS value onto a stored BS returned parts={merged.get('parts')!r}"
    )
    assert _sorted_blobs(merged["fresh"]) == [b"\x02"], (
        f"ADD of a BS value onto an absent attribute returned fresh={merged.get('fresh')!r}"
    )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert set(final) == {"pk", "digest", "parts", "fresh"}, f"final item has {sorted(final)!r}"
    assert final["digest"] == {"B": b"\xa1\xb2"}, f"the B attribute changed to {final['digest']!r}"
    assert _sorted_blobs(final["parts"]) == [b"\x01", b"\x02"], f"parts read back {final['parts']!r}"
    assert _sorted_blobs(final["fresh"]) == [b"\x02"], f"fresh read back {final['fresh']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
