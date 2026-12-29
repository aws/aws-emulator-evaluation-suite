"""update-item-attribute-exists-on-string-set-fails-once-delete-empties-it."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-exists-on-string-set-fails-once-delete-empties-it"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

_NOT_SATISFIED = ("ConditionalCheckFailedException", "The conditional request failed")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _table_gone(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _refused(call):
    """``(code, message)`` ``call`` fails with; raises when the conditional update applies."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update applied although its condition should fail: {resp!r}")


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """attribute_exists() holds on a String Set while any member remains; once DELETE removes its
    last member the attribute is gone, attribute_exists() fails the update with
    ConditionalCheckFailedException and attribute_not_exists() holds.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-ssx-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _table_gone(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    key = {"id": {"S": "set-1"}}
    ddb.put_item(TableName=table, Item={**key, "labels": {"SS": ["amber", "slate"]}})

    def counter_if(condition: str, step: int):
        return lambda: ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET #n = :n",
            ConditionExpression=f"{condition}(#l)",
            ExpressionAttributeNames={"#l": "labels", "#n": "step"},
            ExpressionAttributeValues={":n": {"N": str(step)}},
        )

    def drop_member(member: str) -> None:
        ddb.update_item(
            TableName=table, Key=key, UpdateExpression="DELETE #l :gone",
            ExpressionAttributeNames={"#l": "labels"},
            ExpressionAttributeValues={":gone": {"SS": [member]}},
        )

    def read():
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]

    counter_if("attribute_exists", 1)()
    drop_member("amber")
    item = read()
    assert item.get("labels") == {"SS": ["slate"]}, f"after one DELETE labels read {item!r}"
    counter_if("attribute_exists", 2)()
    assert read().get("step") == {"N": "2"}, "attribute_exists on a one-member set did not apply"

    drop_member("slate")
    item = read()
    assert "labels" not in item, f"DELETE of the last member left the set behind: {item!r}"

    got = _refused(counter_if("attribute_exists", 3))
    assert got == _NOT_SATISFIED, (
        f"attribute_exists(labels) after the set was emptied: expected {_NOT_SATISFIED!r}, got {got!r}"
    )
    assert read().get("step") == {"N": "2"}, "a failed attribute_exists still advanced step"

    counter_if("attribute_not_exists", 4)()
    item = read()
    assert item.get("step") == {"N": "4"} and "labels" not in item, (
        f"attribute_not_exists(labels) on the emptied set did not apply cleanly: {item!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
