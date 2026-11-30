"""update-item-begins-with-string-prefix-gates-the-write."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-begins-with-string-prefix-gates-the-write"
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


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _refused(fn):
    """(code, message, old item) of a refused write; a write that goes through raises."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"], exc.response.get("Item")
    raise AssertionError(f"the conditional write was applied but should not have been: {out!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """begins_with on a String attribute is true for a leading substring, so UpdateItem applies,
    and false for a substring that is not at the start, so the write is refused and nothing changes.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bwstr-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _drop_table(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"id": {"S": "route-7"}}
    seeded = {**key, "path": {"S": "north/harbor/gate"}, "visits": {"N": "0"}}
    ddb.put_item(TableName=table, Item=seeded)

    def bump(prefix: str, **extra):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET visits = visits + :one",
            ConditionExpression="begins_with(#p, :pre)",
            ExpressionAttributeNames={"#p": "path"},
            ExpressionAttributeValues={":one": {"N": "1"}, ":pre": {"S": prefix}},
            ReturnValues="UPDATED_NEW",
            **extra,
        )

    first = bump("north/")
    assert first["Attributes"] == {"visits": {"N": "1"}}, (
        f"a leading-substring begins_with did not apply the update: {first.get('Attributes')!r}"
    )
    whole = bump("north/harbor/gate")
    assert whole["Attributes"] == {"visits": {"N": "2"}}, (
        f"a prefix equal to the whole value did not apply the update: {whole.get('Attributes')!r}"
    )

    code, message, old = _refused(lambda: bump("harbor/", ReturnValuesOnConditionCheckFailure="ALL_OLD"))
    assert (code, message) == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"a substring that does not start the value gave {(code, message)!r}"
    )
    expected = {**seeded, "visits": {"N": "2"}}
    assert old == expected, f"the refused write reported old item {old!r}, expected {expected!r}"

    code, message, _ = _refused(lambda: bump("North/"))
    assert (code, message) == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"a prefix differing only in letter case gave {(code, message)!r}"
    )

    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert stored == expected, f"after two refused writes the item is {stored!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
