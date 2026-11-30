"""update-item-condition-contains-on-string-set-matches-whole-elements-only."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-contains-on-string-set-matches-whole-elements-only"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

CONDITION_FAILED = "The conditional request failed"


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"the conditional update was expected to fail but applied: {answer!r}")


def _remove_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _hits(ddb, table: str, key: dict) -> str:
    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item", {})
    return item.get("hits", {}).get("N", "absent")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """contains() on a String Set is true only for an exact, case-sensitive element, never for
    a substring of one; the same operand against a String attribute matches as a substring.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-contains-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _remove_table(ddb, name))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    key = {"id": {"S": "profile"}}
    ddb.put_item(TableName=table, Item={
        **key,
        "roles": {"SS": ["administrator", "editor"]},
        "title": {"S": "administrator"},
        "hits": {"N": "0"},
    })

    def bump(path: str, needle: str):
        return ddb.update_item(
            TableName=table, Key=key,
            UpdateExpression="SET hits = hits + :one",
            ConditionExpression="contains(#p, :needle)",
            ExpressionAttributeNames={"#p": path},
            ExpressionAttributeValues={":one": {"N": "1"}, ":needle": {"S": needle}},
            ReturnValues="UPDATED_NEW",
        )["Attributes"]

    out = bump("roles", "editor")
    assert out == {"hits": {"N": "1"}}, (
        f"contains(roles, 'editor') on a set holding 'editor' should apply; UPDATED_NEW {out!r}"
    )

    for needle in ("admin", "Editor", "editors"):
        got = _refusal(lambda n=needle: bump("roles", n))
        assert got == ("ConditionalCheckFailedException", CONDITION_FAILED), (
            f"contains(roles, {needle!r}) on the set {{'administrator', 'editor'}} gave {got!r}, "
            f"expected {('ConditionalCheckFailedException', CONDITION_FAILED)!r}"
        )
        hits = _hits(ddb, table, key)
        assert hits == "1", (
            f"after the failed contains(roles, {needle!r}) hits is {hits!r}, expected '1' unchanged"
        )

    # Legal neighbour: the same substring operand against a String attribute is a substring test.
    out = bump("title", "admin")
    assert out == {"hits": {"N": "2"}}, (
        f"contains(title, 'admin') on the String 'administrator' should apply; UPDATED_NEW {out!r}"
    )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item", {})
    assert final.get("hits") == {"N": "2"}, f"final hits is {final.get('hits')!r}, expected 2"
    assert sorted(final.get("roles", {}).get("SS", [])) == ["administrator", "editor"], (
        f"the condition reads must not change the set; roles is {final.get('roles')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
