"""update-item-between-on-number-orders-numerically-inclusive."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-between-on-number-orders-numerically-inclusive"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

# 38 significant digits, the largest precision a Number holds: just above nine.
_JUST_ABOVE_NINE = "9." + "0" * 36 + "1"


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
    """BETWEEN on a Number attribute compares numerically and includes both bounds: 9 lies in
    [1, 10] and [9, 9], not in [9.0...01, 10], and string bounds never match a number.
    An absent attribute or a path under an absent map is never in range.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/HowItWorks.NamingRulesDataTypes.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-between-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _drop_table(ddb, name))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"pk": {"S": "range"}}
    seed = {"pk": {"S": "range"}, "n": {"N": "9"}, "neg": {"N": "-2.5"}, "hits": {"N": "0"}}
    ddb.put_item(TableName=table, Item=seed)

    def hits():
        item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
        return item["hits"]["N"]

    def bump(condition, lo, hi):
        return ddb.update_item(
            TableName=table, Key=key, UpdateExpression="ADD hits :one",
            ConditionExpression=condition,
            ExpressionAttributeValues={":one": {"N": "1"}, ":lo": lo, ":hi": hi},
        )

    cases = [
        # Lexicographically "9" sorts after "10"; numerically it lies inside.
        ("n BETWEEN :lo AND :hi", {"N": "1"}, {"N": "10"}, True),
        ("n BETWEEN :lo AND :hi", {"N": "9"}, {"N": "9"}, True),
        ("n BETWEEN :lo AND :hi", {"N": _JUST_ABOVE_NINE}, {"N": "10"}, False),
        ("n BETWEEN :lo AND :hi", {"N": "-100"}, {"N": "8.9999"}, False),
        ("neg BETWEEN :lo AND :hi", {"N": "-3"}, {"N": "-2.5"}, True),
        ("n BETWEEN :lo AND :hi", {"S": "1"}, {"S": "99"}, False),
        ("absent BETWEEN :lo AND :hi", {"N": "-100"}, {"N": "100"}, False),
        ("nestmap.leafval BETWEEN :lo AND :hi", {"N": "-100"}, {"N": "100"}, False),
    ]
    applied = 0
    for condition, lo, hi, holds in cases:
        label = f"{condition} with :lo={lo!r} :hi={hi!r}"
        if holds:
            bump(condition, lo, hi)
            applied += 1
        else:
            try:
                out = bump(condition, lo, hi)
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
    assert final == {**seed, "hits": {"N": "3"}}, f"final item is {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
