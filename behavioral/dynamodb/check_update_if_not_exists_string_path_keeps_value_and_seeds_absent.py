"""update-if-not-exists-string-path-keeps-value-and-seeds-absent."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-if-not-exists-string-path-keeps-value-and-seeds-absent"
GROUP = "update-expression"
SERVICES = ["dynamodb"]


def _delete_quietly_if_gone(ddb, tname: str):
    def fn() -> None:
        try:
            ddb.delete_table(TableName=tname)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return fn


def _error_of(op) -> tuple[str, str]:
    """The (code, message) ``op`` is refused with; raises if ``op`` is accepted."""
    try:
        res = op()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {res!r}")


@tags(
    "axis:happy-path",
    "cap:c2",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """if_not_exists on a String path evaluates to the stored String, even with a Number default,
    and to the default where the attribute or the whole item is absent; adding a Number to it
    succeeds on an absent path but is refused once the path holds a String.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    tname = ctx.unique_name("sim2real-ine-str-")
    ddb.create_table(
        TableName=tname,
        AttributeDefinitions=[{"AttributeName": "k", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "k", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_delete_quietly_if_gone(ddb, tname))
    ddb.get_waiter("table_exists").wait(
        TableName=tname, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )

    present = {"k": {"S": "has-title"}}
    ddb.put_item(TableName=tname, Item={**present, "title": {"S": "Original"}})

    ddb.update_item(
        TableName=tname,
        Key=present,
        UpdateExpression=(
            "SET title = if_not_exists(title, :fallback), "
            "copy_of = if_not_exists(title, :numeric), "
            "subtitle = if_not_exists(subtitle, :fallback)"
        ),
        ExpressionAttributeValues={":fallback": {"S": "Fallback"}, ":numeric": {"N": "0"}},
    )
    row = ddb.get_item(TableName=tname, Key=present, ConsistentRead=True)["Item"]
    assert row["title"] == {"S": "Original"}, f"an existing String was replaced: {row['title']!r}"
    assert row["copy_of"] == {"S": "Original"}, (
        f"if_not_exists of an existing String with a Number default gave {row['copy_of']!r}"
    )
    assert row["subtitle"] == {"S": "Fallback"}, (
        f"an absent attribute was not seeded with the default: {row.get('subtitle')!r}"
    )

    absent = {"k": {"S": "never-written"}}
    seeded = ddb.update_item(
        TableName=tname,
        Key=absent,
        UpdateExpression="SET title = if_not_exists(title, :fallback)",
        ExpressionAttributeValues={":fallback": {"S": "Fallback"}},
        ReturnValues="ALL_NEW",
    )["Attributes"]
    assert seeded == {**absent, "title": {"S": "Fallback"}}, (
        f"an update on an absent item produced {seeded!r}"
    )

    control = ddb.update_item(
        TableName=tname,
        Key=present,
        UpdateExpression="SET tally = if_not_exists(tally, :zero) + :one",
        ExpressionAttributeValues={":zero": {"N": "0"}, ":one": {"N": "1"}},
        ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert control == {"tally": {"N": "1"}}, (
        f"adding a Number to if_not_exists of an absent path gave {control!r}"
    )
    row = ddb.get_item(TableName=tname, Key=present, ConsistentRead=True)["Item"]
    assert row["tally"] == {"N": "1"}, f"the seeded sum was stored as {row.get('tally')!r}"

    # The existing String makes the arithmetic operand a String, so the sum is refused.
    got = _error_of(
        lambda: ddb.update_item(
            TableName=tname,
            Key=present,
            UpdateExpression="SET title = if_not_exists(title, :zero) + :one",
            ExpressionAttributeValues={":zero": {"N": "0"}, ":one": {"N": "1"}},
        )
    )
    assert got == (
        "ValidationException",
        "An operand in the update expression has an incorrect data type",
    ), f"adding a Number to an existing String through if_not_exists answered {got!r}"
    unchanged = ddb.get_item(TableName=tname, Key=present, ConsistentRead=True)["Item"]
    assert unchanged == row, f"the refused update changed the item to {unchanged!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
