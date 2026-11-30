"""update-item-if-not-exists-on-number-types-the-fallback-only-when-chosen."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-if-not-exists-on-number-types-the-fallback-only-when-chosen"
GROUP = "update-expression"
SERVICES = ["dynamodb"]

_BAD_OPERAND = "An operand in the update expression has an incorrect data type"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _make_table(ctx, ddb) -> str:
    name = ctx.unique_name("sim2real-ine-num-")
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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """if_not_exists on a stored Number yields that Number whatever the fallback's type, so
    arithmetic over it succeeds; the same expression on an item without the attribute is
    refused because the chosen fallback is a String, and that item is left as it was.
    """
    ddb = ctx.client("dynamodb")
    table = _make_table(ctx, ddb)
    holder = {"pk": {"S": "holder"}}
    lacker = {"pk": {"S": "lacker"}}
    ddb.put_item(TableName=table, Item={**holder, "tier": {"N": "7.25"}})
    ddb.put_item(TableName=table, Item={**lacker, "note": {"S": "keep"}})
    values = {":word": {"S": "none"}, ":one": {"N": "1"}}

    got = ddb.update_item(
        TableName=table, Key=holder,
        UpdateExpression="SET picked = if_not_exists(tier, :word), bumped = if_not_exists(tier, :word) + :one",
        ExpressionAttributeValues=values, ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert got == {"picked": {"N": "7.25"}, "bumped": {"N": "8.25"}}, (
        f"on a stored Number the function must yield it and add 1; UPDATED_NEW was {got!r}"
    )

    got = ddb.update_item(
        TableName=table, Key=lacker,
        UpdateExpression="SET picked = if_not_exists(tier, :word), bumped = if_not_exists(tier, :zero) + :one",
        ExpressionAttributeValues={**values, ":zero": {"N": "0"}}, ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert got == {"picked": {"S": "none"}, "bumped": {"N": "1"}}, (
        f"on an absent attribute the function must yield its fallback; UPDATED_NEW was {got!r}"
    )

    refused = _refusal(lambda: ddb.update_item(
        TableName=table, Key=lacker,
        UpdateExpression="SET bumped = if_not_exists(tier, :word) + :one, note = :one",
        ExpressionAttributeValues=values,
    ))
    assert refused == ("ValidationException", _BAD_OPERAND), (
        f"adding 1 to a String fallback must be refused with {_BAD_OPERAND!r}; got {refused!r}"
    )

    items = {
        k["pk"]["S"]: ddb.get_item(TableName=table, Key=k, ConsistentRead=True)["Item"]
        for k in (holder, lacker)
    }
    assert items["lacker"] == {
        **lacker, "note": {"S": "keep"}, "picked": {"S": "none"}, "bumped": {"N": "1"},
    }, f"the refused update must change nothing on the item without the attribute: {items['lacker']!r}"
    assert items["holder"] == {
        **holder, "tier": {"N": "7.25"}, "picked": {"N": "7.25"}, "bumped": {"N": "8.25"},
    }, f"the stored Number must be read, never replaced by the fallback: {items['holder']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
