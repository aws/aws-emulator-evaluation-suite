"""partiql-update-arithmetic-on-string-set-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "partiql-update-arithmetic-on-string-set-rejected"
GROUP = "partiql-update-grammar"
SERVICES = ["dynamodb"]


def _refusal_of(call):
    """(code, message) of the refusal ``call`` raises; raises itself if the call succeeds."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the statement was expected to be refused but returned {answer!r}")


def _remove_table(ddb, table):
    """Delete the table, then poll until it is gone."""
    try:
        ddb.delete_table(TableName=table)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 120
    while True:
        try:
            ddb.describe_table(TableName=table)
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"table {table} was still present two minutes after deletion")
        time.sleep(2)


def _ready(ddb, ctx, table):
    left = ctx.time_left()
    deadline = time.monotonic() + (240.0 if left is None else max(30.0, min(240.0, left - 90.0)))
    while ddb.describe_table(TableName=table)["Table"]["TableStatus"] != "ACTIVE":
        if time.monotonic() > deadline:
            raise AssertionError("the table did not become ACTIVE before its deadline")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A PartiQL UPDATE whose SET adds to or subtracts from a stored String Set is refused and
    changes nothing, while the same arithmetic on a Number and SET_ADD on the set both apply.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-reference.update.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-qlss-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _remove_table(ddb, t))
    _ready(ddb, ctx, table)

    key = {"pk": {"S": "member"}}
    ddb.put_item(TableName=table, Item={
        **key, "roles": {"SS": ["reader", "writer"]}, "logins": {"N": "7"},
    })

    for op in ("+", "-"):
        statement = f"UPDATE \"{table}\" SET roles = roles {op} 1 WHERE pk = 'member'"
        got = _refusal_of(lambda s=statement: ddb.execute_statement(Statement=s))
        assert got == ("ValidationException",
                       "An operand in the update expression has an incorrect data type"), (
            f"SET roles = roles {op} 1 on a String Set answered {got!r}"
        )

    held = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert sorted(held["roles"]["SS"]) == ["reader", "writer"] and held["logins"] == {"N": "7"}, (
        f"the refused statements changed the item to {held!r}"
    )

    # Legal neighbours: the same + on a Number, and SET_ADD of a String Set to the set.
    ddb.execute_statement(
        Statement=f"UPDATE \"{table}\" SET logins = logins + 1 WHERE pk = 'member'"
    )
    ddb.execute_statement(
        Statement=f"UPDATE \"{table}\" SET roles = set_add(roles, <<'owner'>>) WHERE pk = 'member'"
    )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final["logins"] == {"N": "8"}, f"logins + 1 left logins at {final['logins']!r}"
    assert sorted(final["roles"]["SS"]) == ["owner", "reader", "writer"], (
        f"set_add left roles as {final['roles']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
