"""put-item-condition-name-substitute-over-65535-characters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-item-condition-name-substitute-over-65535-characters-rejected"
GROUP = "validation"
SERVICES = ["dynamodb"]

_BOUND = 65535


def _error_of(attempt) -> tuple[str, str]:
    """(code, message) of the ClientError ``attempt`` raises; an accepted write raises here."""
    try:
        out = attempt()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the conditional put was accepted, returning {str(out)[:300]!r}")


def _delete_and_wait(ddb, table: str):
    def teardown() -> None:
        try:
            ddb.delete_table(TableName=table)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        ddb.get_waiter("table_not_exists").wait(
            TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
        )

    return teardown


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A PutItem whose condition names an attribute through a 65535-character substitute is
    evaluated and replaces the item; a 65536-character substitute refuses the put unwritten.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Constraints.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-picn-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "doc", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "doc", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_delete_and_wait(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    bound_name = "p" * _BOUND
    key = {"doc": {"S": "draft"}}
    ddb.put_item(TableName=table, Item={**key, bound_name: {"S": "v1"}})

    # the condition must read the existing attribute, so a wrong match fails as a refusal
    stale = _error_of(lambda: ddb.put_item(
        TableName=table, Item={**key, "rev": {"N": "2"}},
        ConditionExpression="#a = :old",
        ExpressionAttributeNames={"#a": bound_name},
        ExpressionAttributeValues={":old": {"S": "v0"}},
    ))
    assert stale == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"a condition on the {_BOUND}-character name that does not hold gave {stale!r}"
    )

    ddb.put_item(
        TableName=table, Item={**key, "rev": {"N": "2"}},
        ConditionExpression="#a = :old",
        ExpressionAttributeNames={"#a": bound_name},
        ExpressionAttributeValues={":old": {"S": "v1"}},
    )
    replaced = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert replaced == {**key, "rev": {"N": "2"}}, (
        f"the condition that holds should let the put replace the item; read attribute name "
        f"lengths {sorted(len(n) for n in (replaced or {}))!r}"
    )

    over_name = bound_name + "p"
    got = _error_of(lambda: ddb.put_item(
        TableName=table, Item={**key, "rev": {"N": "3"}},
        ConditionExpression="attribute_not_exists(#a)",
        ExpressionAttributeNames={"#a": over_name},
    ))
    want = (
        "ValidationException",
        "1 validation error detected: "
        f"Attribute name is too large, must be less than {_BOUND + 1} bytes for key #a",
    )
    assert got == want, f"a {len(over_name)}-character substitute gave {got!r}, expected {want!r}"

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert final == {**key, "rev": {"N": "2"}}, (
        f"the refused put must leave rev 2 in place; read {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
