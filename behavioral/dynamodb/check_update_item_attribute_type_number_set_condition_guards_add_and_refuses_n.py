"""update-item-attribute-type-number-set-condition-guards-add-and-refuses-n."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-type-number-set-condition-guards-add-and-refuses-n"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]


def _remove_table(ddb, name: str) -> None:
    """Delete ``name``; returns once the table is gone, raises on any other failure."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _caught(call) -> ClientError:
    """Run ``call`` expecting a ClientError; raise if it went through."""
    try:
        response = call()
    except ClientError as exc:
        return exc
    raise AssertionError(f"conditional ADD was expected to be refused, got {response!r}")


def _as_numbers(values) -> set:
    return {float(v) for v in values}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """attribute_type(path, 'NS') is true for a number-set attribute and gates an ADD into it,
    while the scalar neighbour 'N' is false for the same set, so that ADD is refused unapplied.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-nstype-")
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "sensor", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "sensor", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=name: _remove_table(ddb, n))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"sensor": {"S": "probe-7"}}
    ddb.put_item(TableName=name, Item={**key, "readings": {"NS": ["3", "-0.5"]}})

    def add_under(type_name: str, member: str, **extra):
        return ddb.update_item(
            TableName=name,
            Key=key,
            UpdateExpression="ADD #r :more",
            ConditionExpression="attribute_type(#r, :kind)",
            ExpressionAttributeNames={"#r": "readings"},
            ExpressionAttributeValues={":more": {"NS": [member]}, ":kind": {"S": type_name}},
            **extra,
        )

    grown = add_under("NS", "12", ReturnValues="ALL_NEW")["Attributes"]["readings"]
    assert _as_numbers(grown["NS"]) == {3.0, -0.5, 12.0}, (
        f"ADD guarded by attribute_type(readings, 'NS') left readings at {grown!r}, "
        "expected the set {3, -0.5, 12}"
    )

    exc = _caught(lambda: add_under("N", "99", ReturnValuesOnConditionCheckFailure="ALL_OLD"))
    err = exc.response["Error"]
    got = (err.get("Code"), err.get("Message"))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"attribute_type(readings, 'N') on a number set answered {got!r}"
    )
    before = exc.response.get("Item", {}).get("readings")
    assert before is not None and _as_numbers(before["NS"]) == {3.0, -0.5, 12.0}, (
        f"the refused ADD reported the old readings as {before!r}"
    )

    item = ddb.get_item(TableName=name, Key=key, ConsistentRead=True).get("Item")
    assert item is not None, "the sensor item is missing after the conditional ADDs"
    assert _as_numbers(item["readings"]["NS"]) == {3.0, -0.5, 12.0}, (
        f"readings is {item['readings']!r}; 99 must not have been added under the 'N' condition"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
