"""legacy-put-item-comparison-on-absent-attribute-returns-stored-item-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "legacy-put-item-comparison-on-absent-attribute-returns-stored-item-rejected"
GROUP = "conditions"
SERVICES = ["dynamodb"]

_CODE = "ConditionalCheckFailedException"
_TEXT = "The conditional request failed"


def _refused(put):
    """The ClientError ``put`` raises; its success is an AssertionError quoting the response."""
    try:
        resp = put()
    except ClientError as exc:
        return exc
    raise AssertionError(f"the PutItem was expected to be refused but returned {resp!r}")


def _delete_and_wait(ddb, name: str) -> None:
    """Delete ``name``, tolerating only not-found, then wait for the table to disappear."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A PutItem whose legacy Expected compares an attribute the stored item lacks is refused with
    the stored item under ALL_OLD, keeps the old item, and an absent item returns no Item at all.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddbpx-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=table: _delete_and_wait(ddb, n))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    old = {"sku": {"S": "A-77"}, "qty": {"N": "5"}, "bin": {"S": "north"}}
    ddb.put_item(TableName=table, Item=old)
    new = {"sku": {"S": "A-77"}, "qty": {"N": "4"}, "rev": {"N": "2"}}
    on_rev = {"rev": {"ComparisonOperator": "EQ", "AttributeValueList": [{"N": "1"}]}}

    exc = _refused(lambda: ddb.put_item(
        TableName=table, Item=new, Expected=on_rev, ReturnValuesOnConditionCheckFailure="ALL_OLD",
    ))
    got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    assert got == (_CODE, _TEXT), f"EQ on an attribute the item lacks gave {got!r}"
    assert exc.response.get("Item") == old, (
        f"ALL_OLD on the refusal returned {exc.response.get('Item')!r}, expected {old!r}"
    )
    kept = ddb.get_item(TableName=table, Key={"sku": old["sku"]}, ConsistentRead=True).get("Item")
    assert kept == old, f"the refused put replaced the item with {kept!r}"

    fresh = {"sku": {"S": "A-78"}, "qty": {"N": "1"}, "rev": {"N": "2"}}
    exc = _refused(lambda: ddb.put_item(
        TableName=table, Item=fresh, Expected=on_rev, ReturnValuesOnConditionCheckFailure="ALL_OLD",
    ))
    got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    assert got == (_CODE, _TEXT), f"EQ against a key with no item gave {got!r}"
    assert "Item" not in exc.response, (
        f"a refusal for a key with no item returned Item {exc.response.get('Item')!r}"
    )
    none = ddb.get_item(TableName=table, Key={"sku": fresh["sku"]}, ConsistentRead=True)
    assert "Item" not in none, f"the refused put still created {none.get('Item')!r}"

    put = ddb.put_item(
        TableName=table, Item=new, ReturnValues="ALL_OLD",
        Expected={"qty": {"ComparisonOperator": "EQ", "AttributeValueList": [{"N": "5"}]}},
    )
    assert put.get("Attributes") == old, f"the matching put returned ALL_OLD {put.get('Attributes')!r}"
    now = ddb.get_item(TableName=table, Key={"sku": old["sku"]}, ConsistentRead=True).get("Item")
    assert now == new, f"after the matching put the item reads {now!r}, expected {new!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
