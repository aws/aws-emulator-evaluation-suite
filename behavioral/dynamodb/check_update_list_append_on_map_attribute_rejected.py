"""update-list-append-on-map-attribute-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-list-append-on-map-attribute-rejected"
GROUP = "update-expressions"
SERVICES = ["dynamodb"]

_RUNTIME_TYPE = "An operand in the update expression has an incorrect data type"
_LITERAL_TYPE = (
    "1 validation error detected: Invalid UpdateExpression: Incorrect operand type for "
    "operator or function; operator or function: list_append, operand type: M"
)


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused but succeeded: {out!r}")


def _drop_table(ddb, name):
    def undo():
        try:
            ddb.delete_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return undo


def _until_active(ctx, ddb, name):
    """Read the table every 2 s until it is ACTIVE, within the time the check has left."""
    deadline = time.monotonic() + max(30.0, (ctx.time_left() or 300.0) - 60.0)
    while True:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        assert time.monotonic() < deadline, f"table still {status!r} at the deadline"
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """list_append refuses a stored map and a map literal as an operand, leaving the item as it was,
    while the same function on a stored list in that item appends the new elements.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-ddb-lamap-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_drop_table(ddb, table))
    _until_active(ctx, ddb, table)

    key = {"id": {"S": "doc-7"}}
    original = {
        **key,
        "settings": {"M": {"theme": {"S": "dark"}, "size": {"N": "12"}}},
        "steps": {"L": [{"S": "draft"}]},
    }
    ddb.put_item(TableName=table, Item=original)

    got = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="SET settings = list_append(settings, :tail)",
        ExpressionAttributeValues={":tail": {"L": [{"S": "extra"}]}},
    ))
    assert got == ("ValidationException", _RUNTIME_TYPE), (
        f"list_append with a stored map as its first operand gave {got!r}"
    )

    got = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="SET steps = list_append(steps, :obj)",
        ExpressionAttributeValues={":obj": {"M": {"k": {"S": "v"}}}},
    ))
    assert got == ("ValidationException", _LITERAL_TYPE), (
        f"list_append with a map literal as its second operand gave {got!r}"
    )

    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert stored == original, f"refused updates changed the item to {stored!r}"

    ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="SET steps = list_append(steps, :tail)",
        ExpressionAttributeValues={":tail": {"L": [{"S": "review"}, {"S": "publish"}]}},
    )
    after = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert after["steps"] == {"L": [{"S": "draft"}, {"S": "review"}, {"S": "publish"}]}, (
        f"list_append on the stored list produced {after['steps']!r}"
    )
    assert after["settings"] == original["settings"], (
        f"the map attribute changed to {after['settings']!r} though no update touched it"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
