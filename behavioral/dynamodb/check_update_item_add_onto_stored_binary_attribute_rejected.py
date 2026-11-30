"""update-item-add-onto-stored-binary-attribute-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-add-onto-stored-binary-attribute-rejected"
GROUP = "update-expression"
SERVICES = ["dynamodb"]

_WRONG_TYPE = ("ValidationException", "An operand in the update expression has an incorrect data type")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the update was expected to be refused but returned {out!r}")


def _drop_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """ADD onto a stored Binary scalar is refused as a wrong-type operand, whether the value is a
    Number or a Binary Set, and applies no other action; ADD onto a stored Binary Set merges.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-addbin-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    key = {"pk": {"S": "blob-holder"}}
    stored = {
        **key,
        "payload": {"B": b"\x0a\x0b\x0c"},
        "chunks": {"BS": [b"\x01"]},
    }
    ddb.put_item(TableName=table, Item=stored)

    def read() -> dict:
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item", {})

    def update(expr: str, values: dict):
        return lambda: ddb.update_item(
            TableName=table, Key=key, UpdateExpression=expr,
            ExpressionAttributeValues=values, ReturnValues="ALL_NEW",
        )

    got = _refusal(update("ADD payload :n", {":n": {"N": "1"}}))
    assert got == _WRONG_TYPE, f"ADD of a Number onto a stored B attribute answered {got!r}"

    got = _refusal(update("ADD payload :more", {":more": {"BS": [b"\x02"]}}))
    assert got == _WRONG_TYPE, f"ADD of a Binary Set onto a stored B attribute answered {got!r}"

    got = _refusal(update("SET note = :s ADD payload :more",
                          {":s": {"S": "written"}, ":more": {"BS": [b"\x02"]}}))
    assert got == _WRONG_TYPE, f"SET plus ADD onto a stored B attribute answered {got!r}"

    item = read()
    assert item == stored, f"refused ADD updates changed the item to {item!r}"

    # Legal neighbour: the same ADD onto a stored Binary Set merges the element in.
    out = update("ADD chunks :more", {":more": {"BS": [b"\x02"]}})()
    assert sorted(out["Attributes"]["chunks"]["BS"]) == [b"\x01", b"\x02"], (
        f"ADD onto a stored BS returned {out['Attributes']!r}"
    )
    item = read()
    assert sorted(item["chunks"]["BS"]) == [b"\x01", b"\x02"], f"merged BS read back as {item!r}"
    assert item["payload"] == {"B": b"\x0a\x0b\x0c"}, f"payload changed to {item['payload']!r}"
    assert "note" not in item, f"the refused SET left note={item['note']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
