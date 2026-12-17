"""update-item-attribute-type-non-string-type-operand-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-type-non-string-type-operand-rejected"
GROUP = "condition-expression-grammar"
SERVICES = ["dynamodb"]


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes are taken as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_table(ddb, table: str) -> None:
    ddb.delete_table(TableName=table)
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _refused(fn) -> tuple[str, str]:
    """The (code, message) of the refusal ``fn`` raises; an accepted call raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call should have been refused but was applied: {out!r}")


def _type_operand_message(type_name: str) -> str:
    return (
        "1 validation error detected: Invalid ConditionExpression: Incorrect operand type for "
        f"operator or function; operator or function: attribute_type, operand type: {type_name}"
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """attribute_type's type operand must be a String naming a type: a Number or a String Set
    value there is a ValidationException that writes nothing, while the String 'N' holds and applies.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-atyop-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _remove_table(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"sku": {"S": "bolt-m6"}}
    stored = {**key, "price": {"N": "12.4"}}
    ddb.put_item(TableName=table, Item=stored)

    def reprice(type_operand: dict):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET #p = :new",
            ConditionExpression="attribute_type(#p, :t)",
            ExpressionAttributeNames={"#p": "price"},
            ExpressionAttributeValues={":t": type_operand, ":new": {"N": "13.10"}},
        )

    for operand, type_name in (({"N": "1"}, "N"), ({"SS": ["N"]}, "SS")):
        got = _refused(lambda o=operand: reprice(o))
        want = ("ValidationException", _type_operand_message(type_name))
        assert got == want, f"attribute_type with a {type_name} type operand answered {got!r}, expected {want!r}"

    unchanged = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert unchanged == stored, f"the refused writes changed the item to {unchanged!r}"

    # The legal neighbour: the type named by a String value.
    reprice({"S": "N"})
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final == {**key, "price": {"N": "13.1"}}, (
        f"the write guarded by attribute_type(price, 'N') left the item as {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
