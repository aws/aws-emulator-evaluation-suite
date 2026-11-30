"""update-item-attribute-updates-name-length-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-updates-name-length-rejected"
GROUP = "limits"
SERVICES = ["dynamodb"]

_LONGEST = 65535


def _refused_with(fn) -> tuple[str, str]:
    """Code and message of the ClientError ``fn`` raises; raises itself if ``fn`` succeeds."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"UpdateItem was accepted where a refusal was expected: {resp!r}")


def _remove_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """Legacy AttributeUpdates adds an attribute whose name is 65535 bytes, but refuses a
    65536-byte or empty name and leaves the stored item exactly as it was.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-auname-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"id": {"S": "row-1"}}
    ddb.put_item(TableName=table, Item={**key, "colour": {"S": "teal"}})

    at_limit = "a" * _LONGEST
    ddb.update_item(
        TableName=table, Key=key,
        AttributeUpdates={at_limit: {"Action": "PUT", "Value": {"N": "42"}}},
    )
    before = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert before.get(at_limit) == {"N": "42"}, (
        f"the {_LONGEST}-byte attribute should read back as N 42; got {before.get(at_limit)!r}"
    )
    assert sorted(len(n) for n in before) == [2, 6, _LONGEST], (
        f"the item should hold id, colour and the long name; name lengths {sorted(len(n) for n in before)!r}"
    )

    over = "a" * (_LONGEST + 1)
    got = _refused_with(lambda: ddb.update_item(
        TableName=table, Key=key, AttributeUpdates={over: {"Action": "PUT", "Value": {"S": "no"}}}
    ))
    assert got == (
        "ValidationException",
        "1 validation error detected: Attribute name is too large, must be less than 65536 bytes",
    ), f"a {len(over)}-byte AttributeUpdates name should be refused as too large; got {got!r}"

    got = _refused_with(lambda: ddb.update_item(
        TableName=table, Key=key, AttributeUpdates={"": {"Action": "PUT", "Value": {"S": "no"}}}
    ))
    assert got == ("ValidationException", "1 validation error detected: Empty attribute name"), (
        f"an empty AttributeUpdates name should be refused; got {got!r}"
    )

    after = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert after == before, (
        f"the refused updates changed the item: names before {sorted(len(n) for n in before)!r}, "
        f"after {sorted(len(n) for n in after)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
