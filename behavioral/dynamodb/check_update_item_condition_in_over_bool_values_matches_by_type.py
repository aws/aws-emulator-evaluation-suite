"""update-item-condition-in-over-bool-values-matches-by-type."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-in-over-bool-values-matches-by-type"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

_TRUE = {"BOOL": True}
_FALSE = {"BOOL": False}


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
    """A ConditionExpression IN list of BOOL values matches a stored BOOL by type and value:
    true IN (true, false) holds, while a number 1, a string "true" or a stored NULL never matches.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-boolin-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _drop_table(ddb, name))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"pk": {"S": "flags"}}
    seed = {"pk": {"S": "flags"}, "flag": _TRUE, "num": {"N": "1"}, "word": {"S": "true"},
            "blank": {"NULL": True}, "hits": {"N": "0"}}
    ddb.put_item(TableName=table, Item=seed)

    def hits():
        item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
        return item["hits"]["N"]

    def bump(condition, values):
        return ddb.update_item(
            TableName=table, Key=key, UpdateExpression="ADD hits :one",
            ConditionExpression=condition,
            ExpressionAttributeValues={":one": {"N": "1"}, **values},
            ReturnValuesOnConditionCheckFailure="ALL_OLD",
        )

    cases = [
        ("flag IN (:t, :f)", {":t": _TRUE, ":f": _FALSE}, True),
        ("flag IN (:f)", {":f": _FALSE}, False),
        ("flag IN (:n, :s)", {":n": {"N": "1"}, ":s": {"S": "true"}}, False),
        ("num IN (:t, :f)", {":t": _TRUE, ":f": _FALSE}, False),
        ("word IN (:t, :f)", {":t": _TRUE, ":f": _FALSE}, False),
        ("blank IN (:t, :f)", {":t": _TRUE, ":f": _FALSE}, False),
        ("NOT flag IN (:f)", {":f": _FALSE}, True),
        ("flag IN (:f, :n, :t)", {":f": _FALSE, ":n": {"N": "1"}, ":t": _TRUE}, True),
    ]
    applied = 0
    for condition, values, holds in cases:
        before = hits()
        if holds:
            bump(condition, values)
            applied += 1
        else:
            try:
                out = bump(condition, values)
            except ClientError as exc:
                err = exc.response["Error"]
                got = (err["Code"], err["Message"])
                assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
                    f"{condition!r} should be false and fail the write; it gave {got!r}"
                )
                old = exc.response.get("Item")
                assert old == {**seed, "hits": {"N": before}}, (
                    f"{condition!r} failure returned old item {old!r}"
                )
            else:
                raise AssertionError(f"{condition!r} should be false, but the update ran: {out!r}")
        after = hits()
        assert after == str(applied), (
            f"after {condition!r} the counter is {after!r}, expected {applied} applied updates"
        )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final == {**seed, "hits": {"N": "3"}}, f"final item is {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
