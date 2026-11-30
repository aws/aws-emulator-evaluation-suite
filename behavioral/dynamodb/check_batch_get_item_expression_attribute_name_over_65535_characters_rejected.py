"""batch-get-item-expression-attribute-name-over-65535-characters-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-item-expression-attribute-name-over-65535-characters-rejected"
GROUP = "expressions"
SERVICES = ["dynamodb"]


def _refusal(call) -> tuple[str, str]:
    """Code and message of the ClientError ``call`` raises; an accepted call is a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _drop(ddb, name: str) -> None:
    """Delete one table and wait until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _until_active(ddb, name: str) -> None:
    """Poll DescribeTable until the table is ACTIVE; raise with the last status otherwise."""
    status = None
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        time.sleep(2)
    raise AssertionError(f"table never reached ACTIVE; last status {status!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A BatchGetItem projection placeholder resolves to a 65,535-character attribute name and
    returns that attribute; a 65,536-character substitute is refused with ValidationException.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-eanlen-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _drop(ddb, name))
    _until_active(ddb, table)

    longest = "n" * 65535
    ddb.put_item(
        TableName=table,
        Item={"id": {"S": "row-1"}, longest: {"S": "deep"}, "other": {"S": "kept-out"}},
    )

    answer = ddb.batch_get_item(RequestItems={table: {
        "Keys": [{"id": {"S": "row-1"}}],
        "ProjectionExpression": "#wide",
        "ExpressionAttributeNames": {"#wide": longest},
        "ConsistentRead": True,
    }})
    rows = answer["Responses"][table]
    assert answer.get("UnprocessedKeys", {}) == {}, (
        f"one consistent key came back unprocessed: {answer['UnprocessedKeys']!r}"
    )
    assert len(rows) == 1, f"expected the one stored item, got {len(rows)} item(s)"
    shape = {k if len(k) < 100 else f"<{len(k)} chars>": v for k, v in rows[0].items()}
    assert rows[0] == {longest: {"S": "deep"}}, (
        f"projection through the 65,535-character name returned {shape!r}, "
        f"expected only that attribute with value 'deep'"
    )

    too_long = "n" * 65536
    got = _refusal(lambda: ddb.batch_get_item(RequestItems={table: {
        "Keys": [{"id": {"S": "row-1"}}],
        "ProjectionExpression": "#wide",
        "ExpressionAttributeNames": {"#wide": too_long},
        "ConsistentRead": True,
    }}))
    expected = (
        "ValidationException",
        "Attribute name is too large, must be less than 65536 bytes for key #wide",
    )
    assert got == expected, (
        f"65,536-character name: expected {expected!r}, got {got[0]!r} with message head "
        f"{got[1][:200]!r} ({len(got[1])} chars)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
