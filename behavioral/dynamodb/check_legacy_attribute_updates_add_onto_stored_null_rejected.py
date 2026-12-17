"""legacy-attribute-updates-add-onto-stored-null-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "legacy-attribute-updates-add-onto-stored-null-rejected"
GROUP = "legacy-attribute-updates"
SERVICES = ["dynamodb"]

LEGACY_ADD_ON_NULL = "Type mismatch for attribute to update"


def _rejection(call) -> tuple[str, str]:
    """Code and message of the error ``call`` raises; an accepted call fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the legacy ADD onto a NULL attribute was accepted: {reply!r}")


def _remove_table(ddb, ctx, name: str) -> None:
    """Delete the table and poll until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    left = ctx.time_left()
    deadline = time.monotonic() + (180.0 if left is None else max(30.0, min(180.0, left - 5.0)))
    while True:
        try:
            ddb.describe_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"table {name!r} was still present when the delete wait ran out")
        time.sleep(2)


def _wait_active(ddb, ctx, name: str) -> None:
    left = ctx.time_left()
    deadline = time.monotonic() + (180.0 if left is None else max(30.0, left - 60.0))
    while True:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"table {name!r} stayed {status!r} past the wait")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A legacy AttributeUpdates ADD onto an attribute stored as NULL is refused, for a Number and a
    Number Set value alike, and changes nothing; after a PUT stores a Number there the ADD applies.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_AttributeValueUpdate.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-legaddnull-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "slot", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "slot", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _remove_table(ddb, ctx, t))
    _wait_active(ddb, ctx, table)

    key = {"slot": {"S": "meter-a"}}
    written = {**key, "reading": {"NULL": True}, "count": {"N": "2"}}
    ddb.put_item(TableName=table, Item=written)

    def read() -> dict:
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]

    for value in ({"N": "4"}, {"NS": ["4"]}):
        got = _rejection(lambda v=value: ddb.update_item(
            TableName=table, Key=key,
            AttributeUpdates={"reading": {"Action": "ADD", "Value": v}},
        ))
        assert got == ("ValidationException", LEGACY_ADD_ON_NULL), (
            f"legacy ADD of {value!r} onto a NULL attribute answered {got!r}, "
            f"expected {('ValidationException', LEGACY_ADD_ON_NULL)!r}"
        )

    # The refused ADD shares its request with a legal one: neither may land.
    got = _rejection(lambda: ddb.update_item(
        TableName=table, Key=key,
        AttributeUpdates={
            "count": {"Action": "ADD", "Value": {"N": "1"}},
            "reading": {"Action": "ADD", "Value": {"N": "4"}},
        },
    ))
    assert got == ("ValidationException", LEGACY_ADD_ON_NULL), (
        f"a request pairing a legal ADD with an ADD onto NULL answered {got!r}"
    )
    after = read()
    assert after == written, f"refused legacy ADDs changed the item to {after!r}"

    # Legal neighbour: the same ADD onto the stored Number applies.
    reply = ddb.update_item(
        TableName=table, Key=key,
        AttributeUpdates={"count": {"Action": "ADD", "Value": {"N": "1"}}},
        ReturnValues="UPDATED_NEW",
    )
    assert reply.get("Attributes") == {"count": {"N": "3"}}, (
        f"legacy ADD onto a Number returned {reply.get('Attributes')!r}, expected count 3"
    )

    # Restore: PUT a Number over the NULL, then the identical refused ADD applies.
    ddb.update_item(
        TableName=table, Key=key,
        AttributeUpdates={"reading": {"Action": "PUT", "Value": {"N": "10"}}},
    )
    ddb.update_item(
        TableName=table, Key=key,
        AttributeUpdates={"reading": {"Action": "ADD", "Value": {"N": "4"}}},
    )
    final = read()
    want = {**key, "reading": {"N": "14"}, "count": {"N": "3"}}
    assert final == want, f"after the accepted updates the item reads {final!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
