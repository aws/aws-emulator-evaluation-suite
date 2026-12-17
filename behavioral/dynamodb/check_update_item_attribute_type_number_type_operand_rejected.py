"""update-item-attribute-type-number-type-operand-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-type-number-type-operand-rejected"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _refused(fn):
    """The (code, message) a refused call carries; a call that goes through raises."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """attribute_type takes its type name only as a String value: a Number operand is refused as a
    ValidationException and the item is untouched, while the name "N" as a String applies the update.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-atnum-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _remove_table(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"pk": {"S": "stock-line"}}
    ddb.put_item(TableName=table, Item={**key, "qty": {"N": "7"}, "rev": {"N": "0"}})

    def guarded_bump(kind: dict):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET #r = #r + :step",
            ConditionExpression="attribute_type(#q, :kind)",
            ExpressionAttributeNames={"#r": "rev", "#q": "qty"},
            ExpressionAttributeValues={":step": {"N": "1"}, ":kind": kind},
            ReturnValues="UPDATED_NEW",
        )

    def stored_rev() -> str:
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]["rev"]["N"]

    got = _refused(lambda: guarded_bump({"N": "1"}))
    assert got == (
        "ValidationException",
        "1 validation error detected: Invalid ConditionExpression: Incorrect operand type for "
        "operator or function; operator or function: attribute_type, operand type: N",
    ), f"attribute_type with a Number type operand answered {got!r}"
    assert stored_rev() == "0", f"the refused update left rev at {stored_rev()!r}, expected '0'"

    applied = guarded_bump({"S": "N"})
    assert applied.get("Attributes") == {"rev": {"N": "1"}}, (
        f"attribute_type(qty, 'N') on a Number attribute returned {applied.get('Attributes')!r}"
    )
    assert stored_rev() == "1", f"after the accepted update rev reads {stored_rev()!r}, expected '1'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
