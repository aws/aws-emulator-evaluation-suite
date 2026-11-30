"""update-item-remove-list-index-on-null-attribute-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-remove-list-index-on-null-attribute-rejected"
GROUP = "update-expression-grammar"
SERVICES = ["dynamodb"]

_PATH_REFUSED = "The document path provided in the update expression is invalid for update"


def _refused(call):
    """Return (code, message) of the refusal; raise when ``call`` is accepted."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"REMOVE was accepted: {out!r}")


def _delete_table_and_wait(ddb, name):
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
    """REMOVE x[0] where x holds NULL is refused and leaves x NULL, while REMOVE of index 0 on
    a list attribute of the same item drops that element and shifts the rest down.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-null-idx-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "k", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "k", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_table_and_wait(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    key = {"k": {"S": "queue-a"}}
    steps = {"L": [{"S": "wash"}, {"S": "dry"}, {"S": "fold"}]}
    ddb.put_item(TableName=table, Item={**key, "pending": {"NULL": True}, "steps": steps})

    got = _refused(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="REMOVE pending[0]",
    ))
    assert got == ("ValidationException", _PATH_REFUSED), (
        f"REMOVE pending[0] with pending NULL answered {got!r}, expected "
        f"{('ValidationException', _PATH_REFUSED)!r}"
    )
    untouched = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert untouched == {**key, "pending": {"NULL": True}, "steps": steps}, (
        f"the refused REMOVE changed the item to {untouched!r}"
    )

    ddb.update_item(TableName=table, Key=key, UpdateExpression="REMOVE steps[0]")
    shifted = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert shifted["steps"] == {"L": [{"S": "dry"}, {"S": "fold"}]}, (
        f"REMOVE steps[0] on a list left {shifted['steps']!r}"
    )
    assert shifted["pending"] == {"NULL": True}, f"pending became {shifted['pending']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
