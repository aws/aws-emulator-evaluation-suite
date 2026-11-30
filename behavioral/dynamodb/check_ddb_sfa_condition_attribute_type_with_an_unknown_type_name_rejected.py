"""ddb-sfa-condition-attribute-type-with-an-unknown-type-name-rejected."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-sfa-condition-attribute-type-with-an-unknown-type-name-rejected"
GROUP = "conditional-write"
SERVICES = ["dynamodb"]

#: The item's sparse attribute under test. A DynamoDB reserved word, which is why every
#: expression below aliases it.
_ATTR = "status"

_KEY = {"id": {"S": "user-001"}, "timestamp": {"N": "1700000000"}}
_ITEM = {**_KEY, _ATTR: {"S": "active"}, "score": {"N": "100"}}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutItem's ConditionExpression attribute_type(#a, :t) with :t naming no DynamoDB type is
    refused ValidationException, not ConditionalCheckFailedException, and the write never applies.
    """
    ddb = ctx.client("dynamodb")
    name = _make_table(ctx, "neg")
    ddb.put_item(TableName=name, Item=_ITEM)

    # Positive control: the correctly typed condition (status IS a string) lets the write through.
    ddb.put_item(TableName=name, Item={**_ITEM, "score": {"N": "200"}},
                 ConditionExpression="attribute_type(#a, :t)",
                 ExpressionAttributeNames={"#a": _ATTR},
                 ExpressionAttributeValues={":t": {"S": "S"}})
    after_control = ddb.get_item(TableName=name, Key=_KEY, ConsistentRead=True)["Item"]
    assert after_control["score"] == {"N": "200"}, (
        f"the correctly typed condition left score at {after_control.get('score')!r}, expected 200"
    )

    # Break exactly one thing: the type operand names no DynamoDB type.
    code, message = _error(lambda: ddb.put_item(
        TableName=name, Item={**_ITEM, "score": {"N": "999"}},
        ConditionExpression="attribute_type(#a, :t)",
        ExpressionAttributeNames={"#a": _ATTR},
        ExpressionAttributeValues={":t": {"S": "STRING"}}))
    assert code == "ValidationException", (
        f"the malformed condition was refused with {code!r} ({message!r}), expected "
        "ValidationException, not ConditionalCheckFailedException"
    )
    expected = (
        "1 validation error detected: Invalid ConditionExpression: Invalid attribute type name "
        "found; type: STRING, valid types: {S,SS,N,NS,B,BS,BOOL,NULL,L,M}"
    )
    assert message == expected, f"expected message {expected!r}, got {message!r}"

    # The effect is absent: an independent read shows the write never applied.
    after_reject = ddb.get_item(TableName=name, Key=_KEY, ConsistentRead=True)["Item"]
    assert after_reject["score"] == {"N": "200"}, (
        f"after the rejection score was {after_reject.get('score')!r}, expected it to stay at 200"
    )


def _make_table(ctx, label: str) -> str:
    """A table with id (S) HASH + timestamp (N) RANGE, under a minted name, on demand."""
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name(f"sim2real-ddbsfa-{label}-")
    ddb.create_table(
        TableName=name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"},
                   {"AttributeName": "timestamp", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"},
                              {"AttributeName": "timestamp", "AttributeType": "N"}],
        BillingMode="PAY_PER_REQUEST",
    )
    ctx.on_cleanup(lambda: ddb.delete_table(TableName=name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    return name


def _error(fn) -> tuple:
    """The (code, message) of the ClientError fn() raises. Raises when the call SUCCEEDS: real
    AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
