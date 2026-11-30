"""update-item-condition-between-string-set-operands-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-between-string-set-operands-rejected"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

SET_BOUNDS_MESSAGE = (
    "1 validation error detected: Invalid ConditionExpression: "
    "Incorrect operand type for operator or function; "
    "operator or function: BETWEEN, operand type: SS"
)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the update was expected to be refused but succeeded: {answer!r}")


def _drop_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _stored(ddb, table: str, key: dict) -> dict:
    return ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item", {})


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """An UpdateItem condition using BETWEEN with string-set bounds is refused before any write,
    while the same range over string bounds is evaluated, against a string and a stored set alike.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-btwss-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    key = {"pk": {"S": "range-item"}}
    ddb.put_item(
        TableName=table,
        Item={**key, "grade": {"S": "m"}, "labels": {"SS": ["k", "q"]}, "hits": {"N": "0"}},
    )

    # Legal neighbour: the same BETWEEN over string bounds on a string attribute holds and writes.
    ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="SET hits = :one",
        ConditionExpression="grade BETWEEN :lo AND :hi",
        ExpressionAttributeValues={":one": {"N": "1"}, ":lo": {"S": "a"}, ":hi": {"S": "z"}},
    )
    after_control = _stored(ddb, table, key)
    assert after_control.get("hits") == {"N": "1"}, (
        f"BETWEEN 'a' AND 'z' on grade 'm' should have allowed the write; hits is "
        f"{after_control.get('hits')!r}"
    )

    got = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="SET hits = :two",
        ConditionExpression="labels BETWEEN :lo AND :hi",
        ExpressionAttributeValues={
            ":two": {"N": "2"}, ":lo": {"SS": ["a"]}, ":hi": {"SS": ["z"]},
        },
    ))
    assert got == ("ValidationException", SET_BOUNDS_MESSAGE), (
        f"BETWEEN with string-set bounds: expected ValidationException "
        f"{SET_BOUNDS_MESSAGE!r}, got {got!r}"
    )

    # A stored string set against string bounds is a type mismatch at evaluation: the condition
    # is false rather than malformed.
    got = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="SET hits = :three",
        ConditionExpression="labels BETWEEN :lo AND :hi",
        ExpressionAttributeValues={":three": {"N": "3"}, ":lo": {"S": "a"}, ":hi": {"S": "z"}},
    ))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"BETWEEN on a stored string set with string bounds: got {got!r}"
    )

    final = _stored(ddb, table, key)
    assert final.get("hits") == {"N": "1"}, (
        f"a refused or failed update changed hits to {final.get('hits')!r}; "
        "expected the control's 1"
    )
    assert sorted(final.get("labels", {}).get("SS", [])) == ["k", "q"], (
        f"the stored string set changed: {final.get('labels')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
