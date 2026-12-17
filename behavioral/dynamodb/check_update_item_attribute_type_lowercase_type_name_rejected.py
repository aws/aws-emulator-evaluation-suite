"""update-item-attribute-type-lowercase-type-name-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-type-lowercase-type-name-rejected"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _refused(fn):
    """The (code, message) a refused call carries; a call that goes through raises."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """attribute_type type names are case-sensitive: "s" is not a type and the update is refused with
    a ValidationException, item unchanged, while "S" on the same String attribute applies it.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-atcase-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _remove_table(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"pk": {"S": "profile-9"}}
    ddb.put_item(TableName=table, Item={**key, "nick": {"S": "otter"}, "seen": {"N": "0"}})

    def tick(type_name: str):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET #s = #s + :step",
            ConditionExpression="attribute_type(#n, :t)",
            ExpressionAttributeNames={"#s": "seen", "#n": "nick"},
            ExpressionAttributeValues={":step": {"N": "1"}, ":t": {"S": type_name}},
            ReturnValues="UPDATED_NEW",
        )

    def seen() -> str:
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]["seen"]["N"]

    got = _refused(lambda: tick("s"))
    assert got == (
        "ValidationException",
        "1 validation error detected: Invalid ConditionExpression: Invalid attribute type name "
        "found; type: s, valid types: {S,SS,N,NS,B,BS,BOOL,NULL,L,M}",
    ), f"attribute_type with the type name 's' answered {got!r}"
    assert seen() == "0", f"the refused update left seen at {seen()!r}, expected '0'"

    applied = tick("S")
    assert applied.get("Attributes") == {"seen": {"N": "1"}}, (
        f"attribute_type(nick, 'S') on a String attribute returned {applied.get('Attributes')!r}"
    )
    assert seen() == "1", f"after the accepted update seen reads {seen()!r}, expected '1'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
