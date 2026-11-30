"""legacy-attribute-updates-expected-mismatch-returns-stored-item-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "legacy-attribute-updates-expected-mismatch-returns-stored-item-rejected"
GROUP = "conditions"
SERVICES = ["dynamodb"]

_REFUSAL = "The conditional request failed"


def _refusal(fn):
    """The ClientError ``fn`` raises; a success raises AssertionError naming what came back."""
    try:
        out = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _drop_table(ddb, name: str) -> None:
    """Delete ``name`` and wait until DescribeTable no longer finds it; other errors raise."""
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
    """A legacy AttributeUpdates write whose Expected value differs from the stored one is refused,
    hands back the stored item only when ALL_OLD is asked for, and leaves the item unchanged.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddbau-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "ticket", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "ticket", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"ticket": {"S": "T-1042"}}
    stored = {**key, "state": {"S": "open"}, "owner": {"S": "Jane Doe"}, "hits": {"N": "3"}}
    ddb.put_item(TableName=table, Item=stored)

    move = {"state": {"Value": {"S": "closed"}, "Action": "PUT"}}
    stale = {"state": {"Value": {"S": "triaged"}}}

    exc = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key, AttributeUpdates=move, Expected=stale,
        ReturnValuesOnConditionCheckFailure="ALL_OLD",
    ))
    got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    assert got == ("ConditionalCheckFailedException", _REFUSAL), f"mismatched Expected gave {got!r}"
    assert exc.response.get("Item") == stored, (
        f"ALL_OLD on the refusal returned {exc.response.get('Item')!r}, expected the stored {stored!r}"
    )

    exc = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key, AttributeUpdates=move, Expected=stale,
    ))
    got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    assert got == ("ConditionalCheckFailedException", _REFUSAL), f"refusal without ALL_OLD gave {got!r}"
    assert "Item" not in exc.response, (
        f"a refusal that did not ask for ALL_OLD still carried Item {exc.response.get('Item')!r}"
    )

    after = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert after == stored, f"the refused updates changed the item to {after!r}; expected {stored!r}"

    done = ddb.update_item(
        TableName=table, Key=key, AttributeUpdates=move,
        Expected={"state": {"Value": {"S": "open"}}},
        ReturnValuesOnConditionCheckFailure="ALL_OLD", ReturnValues="UPDATED_OLD",
    )
    assert done.get("Attributes") == {"state": {"S": "open"}}, (
        f"the matching update reported UPDATED_OLD {done.get('Attributes')!r}, expected state=open"
    )
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert final == {**stored, "state": {"S": "closed"}}, f"after the matching update the item is {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
