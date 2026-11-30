"""update-item-attribute-exists-holds-on-string-set-attribute."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-exists-holds-on-string-set-attribute"
GROUP = "condition-functions"
SERVICES = ["dynamodb"]

_FAILED = ("ConditionalCheckFailedException", "The conditional request failed")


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


def _refusal(fn):
    """``(code, message, old_item)`` of the refused call; an accepted call raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response.get("Item")
    raise AssertionError(f"the conditional update was accepted: {result!r}")


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """attribute_exists on a String Set attribute holds, so the guarded UpdateItem applies, while
    attribute_not_exists on it and attribute_exists on an absent name both fail the write.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-aess-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    key = {"pk": {"S": "shelf-7"}}
    labels = {"SS": ["amber", "teal", "violet"]}
    ddb.put_item(TableName=table, Item={**key, "labels": labels, "hits": {"N": "4"}})

    def bump(condition: str):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET hits = hits + :one",
            ConditionExpression=condition,
            ExpressionAttributeValues={":one": {"N": "1"}},
            ReturnValues="UPDATED_NEW",
            ReturnValuesOnConditionCheckFailure="ALL_OLD",
        )

    applied = bump("attribute_exists(labels)")
    assert applied["Attributes"] == {"hits": {"N": "5"}}, (
        f"attribute_exists on a String Set returned {applied.get('Attributes')!r}, "
        "expected hits incremented to 5"
    )

    code, message, old = _refusal(lambda: bump("attribute_not_exists(labels)"))
    assert (code, message) == _FAILED, (
        f"attribute_not_exists on a present String Set gave {(code, message)!r}"
    )
    assert old["hits"] == {"N": "5"} and sorted(old["labels"]["SS"]) == labels["SS"], (
        f"the refused update reported the old item as {old!r}"
    )

    code, message, _ = _refusal(lambda: bump("attribute_exists(colours)"))
    assert (code, message) == _FAILED, (
        f"attribute_exists on a name the item lacks gave {(code, message)!r}"
    )

    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert item["hits"] == {"N": "5"}, (
        f"hits is {item['hits']!r} after one applied and two refused updates, expected 5"
    )
    assert sorted(item["labels"]["SS"]) == labels["SS"], (
        f"the String Set read back as {item['labels']!r}"
    )
    assert "colours" not in item, f"a refused condition added an attribute: {item!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
