"""update-item-attribute-type-list-matches-only-l."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-type-list-matches-only-l"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]


def _teardown(undo, *not_found: str):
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
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _condition_failure(fn):
    """Code and message of a refused conditional write; an applied write raises."""
    try:
        applied = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the condition to fail, but the update went through: {applied!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """attribute_type(path, "L") is true for a List attribute and lets UpdateItem write, while "M" on
    the same List is false and refuses it; a list element path is typed by the element it holds.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-atlist-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _remove_table(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"pk": {"S": "recipe"}}
    steps = {"L": [{"S": "mix"}, {"N": "40"}, {"M": {"oven": {"BOOL": True}}}]}
    ddb.put_item(TableName=table, Item={**key, "steps": steps})

    def stamp(path: str, type_token: str, mark: str):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET checked = :m",
            ConditionExpression=f"attribute_type({path}, :t)",
            ExpressionAttributeNames={"#s": "steps"},
            ExpressionAttributeValues={":t": {"S": type_token}, ":m": {"S": mark}},
            ReturnValues="ALL_NEW",
        )

    whole = stamp("#s", "L", "as-list")
    assert whole["Attributes"] == {**key, "steps": steps, "checked": {"S": "as-list"}}, (
        f"attribute_type L on a List did not apply the update: {whole.get('Attributes')!r}"
    )

    element = stamp("#s[1]", "N", "element-number")
    assert element["Attributes"].get("checked") == {"S": "element-number"}, (
        f"attribute_type N on a Number list element did not apply: {element.get('Attributes')!r}"
    )

    got = _condition_failure(lambda: stamp("#s", "M", "as-map"))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"attribute_type M on a List attribute gave {got!r}"
    )
    got = _condition_failure(lambda: stamp("#s[2]", "L", "element-list"))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"attribute_type L on a Map list element gave {got!r}"
    )

    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    expected = {**key, "steps": steps, "checked": {"S": "element-number"}}
    assert stored == expected, f"after the refused writes the item is {stored!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
