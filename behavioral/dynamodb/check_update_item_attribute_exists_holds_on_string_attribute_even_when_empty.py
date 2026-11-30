"""update-item-attribute-exists-holds-on-string-attribute-even-when-empty."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-exists-holds-on-string-attribute-even-when-empty"
GROUP = "condition-functions"
SERVICES = ["dynamodb"]

_CONDITION_FAILED = ("ConditionalCheckFailedException", "The conditional request failed")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _code_and_message(fn):
    """The refused call's ``(code, message)``; a call that goes through raises."""
    try:
        outcome = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the update went through: {outcome!r}")


def _remove_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """attribute_exists holds on a String attribute, the empty string included, so UpdateItem
    writes; attribute_exists on an absent attribute and attribute_not_exists on the String fail
    and leave the item as it was.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-aes-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _remove_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    key = {"id": {"S": "ticket-31"}}
    ddb.put_item(
        TableName=table,
        Item={**key, "owner": {"S": "rivera"}, "note": {"S": ""}, "stage": {"S": "open"}},
    )

    def move(condition: str, path: str, stage: str):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET stage = :s",
            ConditionExpression=condition,
            ExpressionAttributeNames={"#a": path},
            ExpressionAttributeValues={":s": {"S": stage}},
            ReturnValues="ALL_NEW",
        )

    first = move("attribute_exists(#a)", "owner", "triaged")
    assert first["Attributes"]["stage"] == {"S": "triaged"}, (
        f"attribute_exists on a non-empty String left stage {first['Attributes']!r}"
    )

    second = move("attribute_exists(#a)", "note", "assigned")
    assert second["Attributes"]["stage"] == {"S": "assigned"}, (
        f"attribute_exists on an empty String left stage {second['Attributes']!r}"
    )
    assert second["Attributes"]["note"] == {"S": ""}, (
        f"the empty String read back as {second['Attributes'].get('note')!r}"
    )

    absent = _code_and_message(lambda: move("attribute_exists(#a)", "assignee", "escalated"))
    assert absent == _CONDITION_FAILED, (
        f"attribute_exists on an attribute the item lacks gave {absent!r}"
    )
    unchanged = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert unchanged == second["Attributes"], (
        f"the item changed after attribute_exists on an absent attribute failed: {unchanged!r}"
    )

    refused = _code_and_message(lambda: move("attribute_not_exists(#a)", "owner", "closed"))
    assert refused == _CONDITION_FAILED, (
        f"attribute_not_exists on a present String gave {refused!r}"
    )

    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert stored["stage"] == {"S": "assigned"}, (
        f"stage is {stored['stage']!r} after the refused update, expected 'assigned'"
    )
    assert stored["owner"] == {"S": "rivera"} and stored["note"] == {"S": ""}, (
        f"the String attributes changed: {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
