"""update-item-condition-size-of-number-bool-null-attribute-fails-the-write."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-size-of-number-bool-null-attribute-fails-the-write"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

_FAILED = ("ConditionalCheckFailedException", "The conditional request failed")


def _cleanup_call(undo, *gone_codes: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refused(fn):
    """(code, message, returned item) of the refusal ``fn`` raises; a success raises too."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), exc.response.get("Item")
    raise AssertionError(f"the conditional update was applied: {answer!r}")


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """size() of a Number, a Boolean or a NULL attribute makes an UpdateItem condition false even
    against >= 0, refusing the write unchanged; size() of a String and of a List lets it apply.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-sizetype-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "ref", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "ref", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_cleanup_call(lambda: ddb.delete_table(TableName=table),
                                 "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"ref": {"S": "parcel-17"}}
    stored = {
        **key,
        "weight": {"N": "7"},
        "fragile": {"BOOL": True},
        "note": {"NULL": True},
        "code": {"S": "ab-9"},
        "legs": {"L": [{"S": "depot"}, {"S": "van"}]},
        "edits": {"N": "0"},
    }
    ddb.put_item(TableName=table, Item=stored)

    def guarded(attr: str):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET #e = #e + :one",
            ConditionExpression="size(#a) >= :zero",
            ExpressionAttributeNames={"#e": "edits", "#a": attr},
            ExpressionAttributeValues={":one": {"N": "1"}, ":zero": {"N": "0"}},
            ReturnValuesOnConditionCheckFailure="ALL_OLD",
            ReturnValues="UPDATED_NEW",
        )

    for attr in ("weight", "fragile", "note"):
        code, message, old = _refused(lambda a=attr: guarded(a))
        assert (code, message) == _FAILED, (
            f"size({attr}) >= 0 over a {next(iter(stored[attr]))} attribute answered "
            f"{(code, message)!r}, expected {_FAILED!r}"
        )
        assert old == stored, f"the refusal for size({attr}) returned the item as {old!r}"

    unchanged = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert unchanged == stored, f"three refused updates left the item as {unchanged!r}"

    first = guarded("code")
    assert first.get("Attributes") == {"edits": {"N": "1"}}, (
        f"size(code) >= 0 over a String returned {first.get('Attributes')!r}, expected edits 1"
    )
    second = guarded("legs")
    assert second.get("Attributes") == {"edits": {"N": "2"}}, (
        f"size(legs) >= 0 over a List returned {second.get('Attributes')!r}, expected edits 2"
    )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final == {**stored, "edits": {"N": "2"}}, (
        f"after two applied and three refused updates the item reads {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
