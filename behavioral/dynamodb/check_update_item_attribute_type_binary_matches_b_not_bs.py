"""update-item-attribute-type-binary-matches-b-not-bs."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-type-binary-matches-b-not-bs"
GROUP = "condition-functions"
SERVICES = ["dynamodb"]

_NOT_MET = ("ConditionalCheckFailedException", "The conditional request failed")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused_with(fn):
    """``(code, message)`` the call fails with; an accepted call raises naming its reply."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to fail but returned {reply!r}")


def _drop(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """attribute_type(path, 'B') holds on a Binary attribute and the UpdateItem applies; 'BS'
    on that Binary and 'B' on a Binary Set fail the condition, and a lowercase 'b' is invalid.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-atb-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "part", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "part", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    key = {"part": {"S": "gear-12"}}
    blob = b"\x00\x01\xfe\xff"
    ddb.put_item(
        TableName=table,
        Item={
            **key,
            "blob": {"B": blob},
            "chunks": {"BS": [b"\x0a", b"\x0b"]},
            "marks": {"L": []},
        },
    )

    def mark(path: str, type_name: str):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET marks = list_append(marks, :m)",
            ConditionExpression="attribute_type(#p, :t)",
            ExpressionAttributeNames={"#p": path},
            ExpressionAttributeValues={
                ":t": {"S": type_name},
                ":m": {"L": [{"S": f"{path}:{type_name}"}]},
            },
            ReturnValues="UPDATED_NEW",
        )

    held = mark("blob", "B")
    assert held["Attributes"] == {"marks": {"L": [{"S": "blob:B"}]}}, (
        f"attribute_type(blob, 'B') on a Binary returned {held.get('Attributes')!r}"
    )

    as_set = _refused_with(lambda: mark("blob", "BS"))
    assert as_set == _NOT_MET, f"attribute_type(blob, 'BS') on a Binary gave {as_set!r}"

    on_set = _refused_with(lambda: mark("chunks", "B"))
    assert on_set == _NOT_MET, f"attribute_type(chunks, 'B') on a Binary Set gave {on_set!r}"

    lowercase = _refused_with(lambda: mark("blob", "b"))
    assert lowercase == (
        "ValidationException",
        "1 validation error detected: Invalid ConditionExpression: Invalid attribute type name "
        "found; type: b, valid types: {S,SS,N,NS,B,BS,BOOL,NULL,L,M}",
    ), f"attribute_type with the type name 'b' gave {lowercase!r}"

    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert item["marks"] == {"L": [{"S": "blob:B"}]}, (
        f"marks is {item['marks']!r}; only the 'B' condition should have written"
    )
    assert item["blob"] == {"B": blob}, f"the Binary read back as {item['blob']!r}"
    assert sorted(item["chunks"]["BS"]) == [b"\x0a", b"\x0b"], (
        f"the Binary Set read back as {item['chunks']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
