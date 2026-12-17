"""partiql-set-add-onto-stored-null-attribute-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "partiql-set-add-onto-stored-null-attribute-rejected"
GROUP = "partiql"
SERVICES = ["dynamodb"]

SET_ADD_ON_NULL = "An operand in the update expression has an incorrect data type"


def _rejection(call) -> tuple[str, str]:
    """Code and message of the error ``call`` raises; an accepted statement fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"set_add over a NULL attribute was accepted: {reply!r}")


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
    """A PartiQL UPDATE whose set_add reads an attribute stored as NULL is refused and leaves the
    NULL in place; the same statement applies to a String Set and once a set replaces the NULL.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-functions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-pqsetnull-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pid", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pid", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _remove_table(ddb, ctx, t))
    _wait_active(ddb, ctx, table)

    key = {"pid": {"S": "profile-4"}}
    written = {**key, "badges": {"NULL": True}, "roles": {"SS": ["reader"]}}
    ddb.put_item(TableName=table, Item=written)

    def statement(attr: str) -> str:
        return f"UPDATE \"{table}\" SET {attr} = set_add({attr}, <<'editor'>>) WHERE pid = 'profile-4'"

    def read() -> dict:
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]

    got = _rejection(lambda: ddb.execute_statement(Statement=statement("badges")))
    assert got == ("ValidationException", SET_ADD_ON_NULL), (
        f"set_add over a NULL attribute answered {got!r}, "
        f"expected {('ValidationException', SET_ADD_ON_NULL)!r}"
    )
    after = read()
    assert after == written, f"the refused statement changed the item to {after!r}"

    # Legal neighbour: the same statement over the stored String Set adds the member.
    ddb.execute_statement(Statement=statement("roles"))
    grown = read()
    assert sorted(grown["roles"]["SS"]) == ["editor", "reader"], (
        f"set_add over a String Set left roles as {grown['roles']!r}"
    )
    assert grown["badges"] == {"NULL": True}, f"badges changed to {grown['badges']!r}"

    # Restore: replace the NULL with a String Set, and the refused statement now applies.
    ddb.execute_statement(
        Statement=f"UPDATE \"{table}\" SET badges = <<'starter'>> WHERE pid = 'profile-4'"
    )
    ddb.execute_statement(Statement=statement("badges"))
    final = read()
    assert sorted(final["badges"]["SS"]) == ["editor", "starter"], (
        f"set_add after the NULL was replaced left badges as {final['badges']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
