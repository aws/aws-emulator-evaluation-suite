"""update-item-contains-on-stored-map-rejected-for-its-key-and-its-value."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-contains-on-stored-map-rejected-for-its-key-and-its-value"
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


def _gone_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _why_refused(fn):
    """(code, message) ``fn`` is refused with; raises if the update went through."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update went through although it should fail: {got!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """contains() is not defined on a Map: neither one of its keys nor one of its String values
    satisfies an UpdateItem condition on the Map path, while a substring of that value on its path does.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ctmap-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "part", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "part", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _gone_table(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"part": {"S": "valve-22"}}
    finish = {"M": {"colour": {"S": "teal"}, "coat": {"S": "matte"}}}
    ddb.put_item(TableName=table, Item={**key, "finish": finish, "checks": {"N": "0"}})

    def tick(path: str, operand: str):
        names = {"#f": "finish"}
        if "#c" in path:
            names["#c"] = "colour"
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="ADD checks :one",
            ConditionExpression=f"contains({path}, :v)",
            ExpressionAttributeNames=names,
            ExpressionAttributeValues={":one": {"N": "1"}, ":v": {"S": operand}},
            ReturnValues="UPDATED_NEW",
        )

    inner = tick("#f.#c", "ea")
    assert inner["Attributes"] == {"checks": {"N": "1"}}, (
        f"a substring of the Map's String value did not apply: {inner.get('Attributes')!r}"
    )

    by_key = _why_refused(lambda: tick("#f", "colour"))
    assert by_key == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"contains of a Map key on the Map path answered {by_key!r}"
    )

    by_value = _why_refused(lambda: tick("#f", "teal"))
    assert by_value == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"contains of a Map value on the Map path answered {by_value!r}"
    )

    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    expected = {**key, "finish": finish, "checks": {"N": "1"}}
    assert stored == expected, f"the item reads {stored!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
