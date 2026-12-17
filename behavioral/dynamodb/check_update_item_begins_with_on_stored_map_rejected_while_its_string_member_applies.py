"""update-item-begins-with-on-stored-map-rejected-while-its-string-member-applies."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-begins-with-on-stored-map-rejected-while-its-string-member-applies"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _refused(fn):
    """(code, message) the call is refused with; a call that goes through fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the conditional update was expected to fail but returned {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """begins_with on a path holding a Map is false, so UpdateItem fails its condition and NOT of
    it holds, while the same String prefix on the Map's String member applies the update.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bwmap-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "shelf", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "shelf", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _drop_table(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"shelf": {"S": "aisle-4"}}
    spec = {"M": {"title": {"S": "lantern-brass"}, "weight": {"N": "3"}}}
    ddb.put_item(TableName=table, Item={**key, "spec": spec, "seen": {"N": "0"}})

    def bump(condition: str, names: dict):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET seen = seen + :one",
            ConditionExpression=condition,
            ExpressionAttributeNames=names,
            ExpressionAttributeValues={":one": {"N": "1"}, ":pre": {"S": "lantern"}},
            ReturnValues="UPDATED_NEW",
        )

    member = bump("begins_with(#s.#t, :pre)", {"#s": "spec", "#t": "title"})
    assert member["Attributes"] == {"seen": {"N": "1"}}, (
        f"the prefix on the Map's String member did not apply: {member.get('Attributes')!r}"
    )

    got = _refused(lambda: bump("begins_with(#s, :pre)", {"#s": "spec"}))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"begins_with on the Map attribute itself answered {got!r}"
    )

    negated = bump("NOT begins_with(#s, :pre)", {"#s": "spec"})
    assert negated["Attributes"] == {"seen": {"N": "2"}}, (
        f"NOT begins_with on the Map attribute did not apply: {negated.get('Attributes')!r}"
    )

    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    expected = {**key, "spec": spec, "seen": {"N": "2"}}
    assert stored == expected, f"the item reads {stored!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
