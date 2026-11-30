"""delete-item-return-values-on-condition-check-failure-all-new-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-item-return-values-on-condition-check-failure-all-new-rejected"
GROUP = "conditional-writes"
SERVICES = ["dynamodb"]


def _refusal(call):
    """(code, message, response) of a call that must be refused; a success raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"], exc.response
    raise AssertionError(f"the call was accepted, answering {answer!r}")


def _drop_table(ddb, name: str) -> None:
    """Delete ``name`` and wait until it is gone; an already-absent table is fine."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """DeleteItem refuses ReturnValuesOnConditionCheckFailure 'ALL_NEW' (valid only for ReturnValues)
    before evaluating a true condition, so the item survives; ALL_OLD returns it on a failed check.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-rvoccf-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    key = {"pk": {"S": "order-7"}}
    stored = {**key, "state": {"S": "open"}, "rev": {"N": "3"}}
    ddb.put_item(TableName=table, Item=stored)

    code, message, _ = _refusal(lambda: ddb.delete_item(
        TableName=table, Key=key,
        ConditionExpression="#s = :open",
        ExpressionAttributeNames={"#s": "state"},
        ExpressionAttributeValues={":open": {"S": "open"}},
        ReturnValuesOnConditionCheckFailure="ALL_NEW",
    ))
    want = (
        "ValidationException",
        "1 validation error detected: Value 'ALL_NEW' at 'returnValuesOnConditionCheckFailure' "
        "failed to satisfy constraint: Member must satisfy enum value set: [ALL_OLD, NONE]",
    )
    assert (code, message) == want, f"DeleteItem answered {(code, message)!r}, expected {want!r}"

    kept = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert kept == stored, f"the refused delete changed the item: now {kept!r}, was {stored!r}"

    code, message, response = _refusal(lambda: ddb.delete_item(
        TableName=table, Key=key,
        ConditionExpression="#s = :closed",
        ExpressionAttributeNames={"#s": "state"},
        ExpressionAttributeValues={":closed": {"S": "closed"}},
        ReturnValuesOnConditionCheckFailure="ALL_OLD",
    ))
    assert (code, message) == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"a false condition answered {(code, message)!r}"
    )
    assert response.get("Item") == stored, (
        f"ALL_OLD on a failed check returned {response.get('Item')!r}, expected the stored item"
    )

    done = ddb.delete_item(
        TableName=table, Key=key,
        ConditionExpression="#s = :open",
        ExpressionAttributeNames={"#s": "state"},
        ExpressionAttributeValues={":open": {"S": "open"}},
        ReturnValuesOnConditionCheckFailure="NONE",
    )
    assert "Attributes" not in done, f"a plain delete returned attributes: {done.get('Attributes')!r}"
    gone = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)
    assert "Item" not in gone, f"the item is still readable after its delete: {gone.get('Item')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
