"""conditional-put-of-numerically-equal-key-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "conditional-put-of-numerically-equal-key-rejected"
GROUP = "conditional_writes"
SERVICES = ["dynamodb"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> dict:
    """The full error response of a call that must be refused; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A create-only PutItem (attribute_not_exists on the key) is refused when the item exists
    under another spelling of the same Number key, and the stored item is left as it was.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-numcond-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "order", "AttributeType": "N"}],
        KeySchema=[{"AttributeName": "order", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table),
                             "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 120})

    def create_only(number: str, owner: str):
        return ddb.put_item(
            TableName=table,
            Item={"order": {"N": number}, "owner": {"S": owner}},
            ConditionExpression="attribute_not_exists(#k)",
            ExpressionAttributeNames={"#k": "order"},
            ReturnValuesOnConditionCheckFailure="ALL_OLD",
        )

    # Positive control: the create-only put succeeds on a key that is not there yet.
    create_only("700", "first-writer")
    seeded = ddb.get_item(TableName=table, Key={"order": {"N": "700"}},
                          ConsistentRead=True).get("Item")
    assert seeded == {"order": {"N": "700"}, "owner": {"S": "first-writer"}}, (
        f"the create-only put of order 700 read back as {seeded!r}"
    )

    resp = _refusal(lambda: create_only("7.00E2", "second-writer"))
    got = (resp["Error"]["Code"], resp["Error"]["Message"])
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"a create-only put of '7.00E2' over the stored 700 answered {got!r}"
    )
    assert resp.get("Item") == {"order": {"N": "700"}, "owner": {"S": "first-writer"}}, (
        f"the refusal reported the existing item as {resp.get('Item')!r}; expected order 700 "
        "owned by first-writer"
    )

    after = ddb.get_item(TableName=table, Key={"order": {"N": "7E2"}},
                         ConsistentRead=True).get("Item")
    assert after == {"order": {"N": "700"}, "owner": {"S": "first-writer"}}, (
        f"after the refused put the item reads {after!r}; it must be unchanged"
    )

    # Legal neighbour: a numerically different key passes the same condition.
    create_only("700.5", "second-writer")
    other = ddb.get_item(TableName=table, Key={"order": {"N": "700.50"}},
                         ConsistentRead=True).get("Item")
    assert other == {"order": {"N": "700.5"}, "owner": {"S": "second-writer"}}, (
        f"the create-only put of order 700.5 read back as {other!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
