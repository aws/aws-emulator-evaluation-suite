"""update-item-remove-list-index-on-bool-attribute-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-remove-list-index-on-bool-attribute-rejected"
GROUP = "update-expression"
SERVICES = ["dynamodb"]

_BAD_PATH = "The document path provided in the update expression is invalid for update"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _make_table(ctx, ddb) -> str:
    name = ctx.unique_name("sim2real-rm-bool-")
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )

    def drop() -> None:
        try:
            ddb.delete_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        ddb.get_waiter("table_not_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
        )

    ctx.on_cleanup(drop)
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return name


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """REMOVE of a list index on a Boolean attribute is refused, alone or beside a valid list
    removal, and leaves the item whole; the same index on a List, and the Boolean itself, remove.
    """
    ddb = ctx.client("dynamodb")
    table = _make_table(ctx, ddb)
    key = {"pk": {"S": "switch"}}
    original = {**key, "enabled": {"BOOL": True}, "steps": {"L": [{"BOOL": True}, {"S": "drain"}]}}
    ddb.put_item(TableName=table, Item=original)

    def stored() -> dict:
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item", {})

    alone = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="REMOVE enabled[0]"))
    assert alone == ("ValidationException", _BAD_PATH), (
        f"an index into a Boolean must be refused with {_BAD_PATH!r}; got {alone!r}"
    )
    after = stored()
    assert after == original, f"the refused REMOVE changed the item: {after!r}"

    paired = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="REMOVE steps[1], enabled[0]"))
    assert paired == ("ValidationException", _BAD_PATH), (
        f"the Boolean index beside a valid one must be refused with {_BAD_PATH!r}; got {paired!r}"
    )
    after = stored()
    assert after == original, (
        f"the valid list removal in a refused expression must not apply: {after!r}"
    )

    ddb.update_item(TableName=table, Key=key, UpdateExpression="REMOVE steps[1]")
    after = stored()
    assert after.get("steps") == {"L": [{"BOOL": True}]}, (
        f"REMOVE steps[1] on the List must drop its second element; steps is {after.get('steps')!r}"
    )

    ddb.update_item(TableName=table, Key=key, UpdateExpression="REMOVE enabled")
    after = stored()
    assert after == {**key, "steps": {"L": [{"BOOL": True}]}}, (
        f"REMOVE of the whole Boolean must drop it and nothing else: {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
