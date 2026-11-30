"""update-item-number-comparison-exact-beyond-double-precision."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-number-comparison-exact-beyond-double-precision"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

_TWO_53 = str(2**53)
_TWO_53_PLUS_ONE = str(2**53 + 1)
# Two 38-digit numbers that differ only in their last digit.
_WIDE = "1" + "0" * 36 + "1"
_WIDE_FLOOR = "1" + "0" * 37


def _drop_table(ddb, name):
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """<, <=, > and >= on a Number attribute compare exact decimals at 38 digits, past 2^53 and
    across exponent forms; a number against a string value, or an absent attribute, is false.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/HowItWorks.NamingRulesDataTypes.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-numcmp-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _drop_table(ddb, name))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"pk": {"S": "numbers"}}
    seed = {"pk": {"S": "numbers"}, "big": {"N": _TWO_53_PLUS_ONE}, "wide": {"N": _WIDE},
            "hundred": {"N": "100"}, "hits": {"N": "0"}}
    ddb.put_item(TableName=table, Item=seed)

    def hits():
        item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
        return item["hits"]["N"]

    def bump(condition, value):
        return ddb.update_item(
            TableName=table, Key=key, UpdateExpression="ADD hits :one",
            ConditionExpression=condition,
            ExpressionAttributeValues={":one": {"N": "1"}, ":v": value},
        )

    cases = [
        ("big > :v", {"N": _TWO_53}, True),
        ("big <= :v", {"N": _TWO_53}, False),
        ("big >= :v", {"N": _TWO_53_PLUS_ONE + ".000"}, True),
        ("big < :v", {"N": _TWO_53_PLUS_ONE + ".000"}, False),
        ("wide > :v", {"N": _WIDE_FLOOR}, True),
        ("wide <= :v", {"N": _WIDE_FLOOR}, False),
        ("hundred <= :v", {"N": "1E+2"}, True),
        ("hundred < :v", {"N": "1E+2"}, False),
        ("hundred > :v", {"S": "1"}, False),
        ("absent < :v", {"N": "1"}, False),
        ("absent >= :v", {"N": "-1"}, False),
    ]
    applied = 0
    for condition, value, holds in cases:
        label = f"{condition} with :v={value!r}"
        if holds:
            bump(condition, value)
            applied += 1
        else:
            try:
                out = bump(condition, value)
            except ClientError as exc:
                err = exc.response["Error"]
                got = (err["Code"], err["Message"])
                assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
                    f"{label} should be false and fail the write; it gave {got!r}"
                )
            else:
                raise AssertionError(f"{label} should be false, but the update ran: {out!r}")
        after = hits()
        assert after == str(applied), (
            f"after {label} the counter is {after!r}, expected {applied} applied updates"
        )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final == {**seed, "hits": {"N": "4"}}, f"final item is {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
