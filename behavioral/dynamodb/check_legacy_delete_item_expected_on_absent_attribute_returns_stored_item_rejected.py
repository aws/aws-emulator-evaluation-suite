"""legacy-delete-item-expected-on-absent-attribute-returns-stored-item-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "legacy-delete-item-expected-on-absent-attribute-returns-stored-item-rejected"
GROUP = "conditions"
SERVICES = ["dynamodb"]

_FAILED = ("ConditionalCheckFailedException", "The conditional request failed")


def _expect_refused(call):
    """Return the ClientError ``call`` raises; raise AssertionError if it succeeds."""
    try:
        answer = call()
    except ClientError as err:
        return err
    raise AssertionError(f"expected a refusal, the delete returned {answer!r}")


def _remove_table(ddb, name: str) -> None:
    """Delete table ``name`` and block until it is gone; any error but not-found raises."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A DeleteItem whose legacy Expected names an attribute the item lacks is refused, returns the
    whole stored item under ALL_OLD, and the item survives until an Expected that matches.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddbdx-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "shelf", "KeyType": "HASH"},
                   {"AttributeName": "slot", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": "shelf", "AttributeType": "S"},
                              {"AttributeName": "slot", "AttributeType": "N"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=table: _remove_table(ddb, n))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"shelf": {"S": "B7"}, "slot": {"N": "12"}}
    row = {**key, "label": {"S": "spare fuses"}, "tags": {"SS": ["red", "small"]}}
    ddb.put_item(TableName=table, Item=row)

    err = _expect_refused(lambda: ddb.delete_item(
        TableName=table, Key=key,
        Expected={"checkedOutBy": {"Value": {"S": "Richard Roe"}}},
        ReturnValuesOnConditionCheckFailure="ALL_OLD",
    ))
    pair = (err.response["Error"]["Code"], err.response["Error"]["Message"])
    assert pair == _FAILED, f"Expected on a missing attribute gave {pair!r}, wanted {_FAILED!r}"
    assert err.response.get("Item") == row, (
        f"the refusal's ALL_OLD item was {err.response.get('Item')!r}, expected {row!r}"
    )

    still = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert still == row, f"the refused delete altered or removed the item: {still!r}"

    gone = ddb.delete_item(
        TableName=table, Key=key,
        Expected={"label": {"Value": {"S": "spare fuses"}}},
        ReturnValues="ALL_OLD",
    )
    assert gone.get("Attributes") == row, (
        f"the matching delete returned ALL_OLD {gone.get('Attributes')!r}, expected {row!r}"
    )
    left = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)
    assert "Item" not in left, f"the item is still readable after the matching delete: {left.get('Item')!r}"

    err = _expect_refused(lambda: ddb.delete_item(
        TableName=table, Key=key,
        Expected={"label": {"Value": {"S": "spare fuses"}}},
        ReturnValuesOnConditionCheckFailure="ALL_OLD",
    ))
    pair = (err.response["Error"]["Code"], err.response["Error"]["Message"])
    assert pair == _FAILED, f"Expected against the deleted item gave {pair!r}, wanted {_FAILED!r}"
    assert "Item" not in err.response, (
        f"a refusal on an absent item returned Item {err.response.get('Item')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
