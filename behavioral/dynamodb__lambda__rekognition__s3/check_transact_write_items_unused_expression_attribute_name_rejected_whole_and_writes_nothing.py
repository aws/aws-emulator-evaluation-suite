"""transact-write-items-unused-expression-attribute-name-rejected-whole-and-writes-nothing."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "transact-write-items-unused-expression-attribute-name-rejected-whole-and-writes-nothing"
GROUP = "environment-fidelity"
SERVICES = ["dynamodb", "lambda", "rekognition", "s3"]

_GUARD = "attribute_not_exists(image_name)"


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An unused ExpressionAttributeNames entry in one member fails the whole TransactWriteItems request with a
    top-level ValidationException, not a cancellation, and the sibling member writes nothing; without it the same request commits."""
    ddb = ctx.client("dynamodb")
    table = _table(ctx, ddb)
    alpha = {"image_name": {"S": "alpha.jpg"}, "labels": {"S": "Maroon,Logo"}}
    beta = {"image_name": {"S": "beta.jpg"}, "labels": {"S": "Navy,Rectangle"}}
    gamma = {"image_name": {"S": "gamma.jpg"}, "labels": {"S": "Teal,Circle"}}

    ddb.transact_write_items(TransactItems=[
        {"Put": {"TableName": table, "Item": alpha, "ConditionExpression": _GUARD}}])
    assert _read(ddb, table, {"image_name": {"S": "alpha.jpg"}}) == alpha, (
        "control: a guarded one-member transaction should commit alpha.jpg"
    )

    def members(extra: dict) -> list[dict]:
        return [
            {"Put": {"TableName": table, "Item": beta, "ConditionExpression": _GUARD}},
            {"Put": {"TableName": table, "Item": gamma, "ConditionExpression": _GUARD, **extra}},
        ]

    got = _error(lambda: ddb.transact_write_items(
        TransactItems=members({"ExpressionAttributeNames": {"#unused": "labels"}})))
    assert got == ("ValidationException",
                   "Value provided in ExpressionAttributeNames unused in expressions: keys: {#unused}"), (
        f"an unused attribute name should fail the request before any condition is evaluated, got {got!r}"
    )
    for item in (beta, gamma):
        key = {"image_name": item["image_name"]}
        assert _read(ddb, table, key) is None, (
            f"the rejected transaction wrote {key['image_name']['S']}: {_read(ddb, table, key)!r}"
        )

    ddb.transact_write_items(TransactItems=members({}))
    for item in (beta, gamma):
        key = {"image_name": item["image_name"]}
        assert _read(ddb, table, key) == item, (
            f"without the unused name the transaction should commit {item!r}, read {_read(ddb, table, key)!r}"
        )


# ===== helpers =====
def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; raises if the call succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _table(ctx, ddb) -> str:
    name = ctx.unique_name("sim2real-scn-labels-")
    ddb.create_table(TableName=name,
                     AttributeDefinitions=[{"AttributeName": "image_name", "AttributeType": "S"}],
                     KeySchema=[{"AttributeName": "image_name", "KeyType": "HASH"}],
                     ProvisionedThroughput={"ReadCapacityUnits": 5, "WriteCapacityUnits": 5},
                     Tags=[{"Key": "sim2real", "Value": "reference-architectures"}])
    ctx.on_cleanup(lambda: ctx.client("dynamodb").delete_table(TableName=name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 250})
    return name


def _read(ddb, table: str, key: dict):
    """The item at key by a strongly consistent GetItem, or None when there is none."""
    return ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
