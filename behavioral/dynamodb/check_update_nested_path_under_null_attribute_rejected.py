"""update-nested-path-under-null-attribute-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-nested-path-under-null-attribute-rejected"
GROUP = "update-expression-paths"
SERVICES = ["dynamodb"]

_INVALID_FOR_UPDATE = "The document path provided in the update expression is invalid for update"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _refused(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update went through where a refusal was expected: {answer!r}")


def _remove_table(ddb, table: str) -> None:
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A nested SET or REMOVE path whose parent holds NULL is refused and the NULL stays,
    while a condition may name that path; once the parent is a Map the same SET succeeds.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-nullpath-")
    ddb.create_table(
        TableName=table,
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _remove_table(ddb, t))
    deadline = time.monotonic() + max(30.0, min(240.0, _time_left(ctx) - 60.0))
    while ddb.describe_table(TableName=table)["Table"]["TableStatus"] != "ACTIVE":
        if time.monotonic() > deadline:
            raise AssertionError("table did not become ACTIVE")
        time.sleep(2)

    key = {"id": {"S": "profile"}}
    ddb.put_item(TableName=table, Item={**key, "prefs": {"NULL": True}, "seen": {"N": "0"}})
    color = {":c": {"S": "teal"}}

    code, message = _refused(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET prefs.color = :c",
        ExpressionAttributeValues=color,
    ))
    assert (code, message) == ("ValidationException", _INVALID_FOR_UPDATE), (
        f"SET prefs.color with prefs stored as NULL answered {code!r} {message!r}"
    )
    code, message = _refused(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="REMOVE prefs.color",
    ))
    assert (code, message) == ("ValidationException", _INVALID_FOR_UPDATE), (
        f"REMOVE prefs.color with prefs stored as NULL answered {code!r} {message!r}"
    )

    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert stored["prefs"] == {"NULL": True}, f"refused updates changed prefs to {stored['prefs']!r}"

    # A condition reading the same nested path is legal and finds nothing there.
    ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET seen = :one",
        ConditionExpression="attribute_not_exists(prefs.color)",
        ExpressionAttributeValues={":one": {"N": "1"}},
    )

    # Restore a container under prefs, then the identical SET is accepted.
    ddb.update_item(TableName=table, Key=key, UpdateExpression="SET prefs = :empty",
                    ExpressionAttributeValues={":empty": {"M": {}}})
    ddb.update_item(TableName=table, Key=key, UpdateExpression="SET prefs.color = :c",
                    ExpressionAttributeValues=color)
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final["prefs"] == {"M": {"color": {"S": "teal"}}}, f"prefs ended as {final['prefs']!r}"
    assert final["seen"] == {"N": "1"}, f"the condition on prefs.color left seen at {final['seen']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
