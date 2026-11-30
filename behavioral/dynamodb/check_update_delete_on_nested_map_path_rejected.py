"""update-delete-on-nested-map-path-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-delete-on-nested-map-path-rejected"
GROUP = "update-expression"
SERVICES = ["dynamodb"]

_WRONG_TYPE = "An operand in the update expression has an incorrect data type"


def _refusal(fn):
    """(code, message) of the ClientError fn() raises; a success raises, quoting the response."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused but succeeded: {got!r}")


def _drop_table(ddb, ctx, name):
    """Delete the table and poll until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + max(30.0, min(120.0, ctx.time_left() or 120.0))
    while time.monotonic() < deadline:
        try:
            ddb.describe_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("table still present after its delete; deadline passed")


def _until_active(ddb, ctx, name):
    """Poll DescribeTable until the table reports ACTIVE."""
    deadline = time.monotonic() + max(30.0, (ctx.time_left() or 300.0) - 60.0)
    status = None
    while time.monotonic() < deadline:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        time.sleep(2)
    raise AssertionError(f"table never became ACTIVE; last status {status!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """DELETE refuses a Map reached through a nested document path, even when the subset names
    one of its keys, and leaves the item as it was; DELETE on a nested String Set removes members.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-del-nested-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, ctx, table))
    _until_active(ddb, ctx, table)

    key = {"id": {"S": "profile-1"}}
    stored = {
        **key,
        "profile": {"M": {
            "flags": {"M": {"beta": {"BOOL": True}, "dark": {"BOOL": False}}},
            "labels": {"SS": ["blue", "green", "red"]},
        }},
    }
    ddb.put_item(TableName=table, Item=stored)
    names = {"#p": "profile", "#f": "flags"}

    # The subset names a key of the nested map; DELETE still only operates on sets.
    code, msg = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="DELETE #p.#f :gone",
        ExpressionAttributeNames=names, ExpressionAttributeValues={":gone": {"SS": ["beta"]}},
    ))
    assert (code, msg) == ("ValidationException", _WRONG_TYPE), (
        f"DELETE profile.flags with profile.flags stored as M answered {(code, msg)!r}, "
        f"expected {('ValidationException', _WRONG_TYPE)!r}"
    )

    unchanged = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert unchanged == stored, (
        f"the refused DELETE changed the item: {unchanged!r}, expected {stored!r}"
    )

    # Legal neighbour: the same nested DELETE on the String Set sibling.
    ddb.update_item(
        TableName=table, Key=key, UpdateExpression="DELETE #p.#l :gone",
        ExpressionAttributeNames={"#p": "profile", "#l": "labels"},
        ExpressionAttributeValues={":gone": {"SS": ["green", "purple"]}},
    )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    profile = final.get("profile", {}).get("M", {})
    labels = profile.get("labels", {}).get("SS")
    assert labels is not None and sorted(labels) == ["blue", "red"], (
        f"after DELETE of green and purple, profile.labels reads {profile.get('labels')!r}, "
        "expected the String Set {blue, red}"
    )
    assert profile.get("flags") == stored["profile"]["M"]["flags"], (
        f"profile.flags changed to {profile.get('flags')!r} after the set DELETE"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
