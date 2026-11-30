"""update-item-set-nested-path-through-string-scalar-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-set-nested-path-through-string-scalar-rejected"
GROUP = "update-expression-grammar"
SERVICES = ["dynamodb"]

_BAD_DOC_PATH = "The document path provided in the update expression is invalid for update"


def _code_and_message(call):
    """The refusal ``call`` raises as (code, message); it raises itself if ``call`` succeeds."""
    try:
        reply = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a refusal, the call returned {reply!r}")


def _remove_table(ddb, name):
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """SET on a.b where a holds a String is refused without touching the item, and SET on the
    neighbouring path c.b where c holds a map writes the nested key under the same placeholders.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-s-nest-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    key = {"pk": {"S": "order-7"}}
    ddb.put_item(
        TableName=table,
        Item={**key, "label": {"S": "fragile"}, "ship": {"M": {"zone": {"N": "3"}}}},
    )

    got = _code_and_message(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET #a.#k = :v",
        ExpressionAttributeNames={"#a": "label", "#k": "carrier"},
        ExpressionAttributeValues={":v": {"S": "rail"}},
    ))
    assert got == ("ValidationException", _BAD_DOC_PATH), (
        f"SET label.carrier with label a String answered {got!r}, expected "
        f"{('ValidationException', _BAD_DOC_PATH)!r}"
    )

    kept = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert kept == {**key, "label": {"S": "fragile"}, "ship": {"M": {"zone": {"N": "3"}}}}, (
        f"the refused update altered the item to {kept!r}"
    )

    reply = ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET #a.#k = :v",
        ExpressionAttributeNames={"#a": "ship", "#k": "carrier"},
        ExpressionAttributeValues={":v": {"S": "rail"}},
        ReturnValues="UPDATED_NEW",
    )
    assert reply["Attributes"] == {"ship": {"M": {"carrier": {"S": "rail"}}}}, (
        f"UPDATED_NEW for SET ship.carrier was {reply['Attributes']!r}"
    )
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final["ship"] == {"M": {"zone": {"N": "3"}, "carrier": {"S": "rail"}}}, (
        f"after SET ship.carrier the map reads {final['ship']!r}"
    )
    assert final["label"] == {"S": "fragile"}, f"label changed to {final['label']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
