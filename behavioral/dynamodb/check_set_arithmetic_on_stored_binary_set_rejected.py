"""set-arithmetic-on-stored-binary-set-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "set-arithmetic-on-stored-binary-set-rejected"
GROUP = "update-expression-types"
SERVICES = ["dynamodb"]

BAD_OPERAND = "An operand in the update expression has an incorrect data type"


def _refusal(call):
    """Code and message of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was accepted, answer {answer!r}")


def _drop_table(ddb, table):
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """SET path + operand and path - operand on a stored binary set is refused as a type error,
    applies none of the update's actions, while the same arithmetic on a stored number applies."""
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bsarith-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    key = {"sku": {"S": "widget-7"}}
    digests = [b"\x0a\x0b", b"\xfe\x01\x7f"]
    ddb.put_item(
        TableName=table,
        Item={**key, "digests": {"BS": digests}, "stock": {"N": "40"}},
    )

    grown = ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="SET stock = stock + :delta",
        ExpressionAttributeValues={":delta": {"N": "2"}},
        ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert grown == {"stock": {"N": "42"}}, f"stock + 2 on a number gave {grown!r}"

    for op in ("+", "-"):
        code, message = _refusal(lambda op=op: ddb.update_item(
            TableName=table, Key=key,
            UpdateExpression=f"SET digests = digests {op} :delta, touched = :flag",
            ExpressionAttributeValues={":delta": {"N": "2"}, ":flag": {"BOOL": True}},
        ))
        assert code == "ValidationException", f"digests {op} :delta gave code {code!r}"
        assert message == BAD_OPERAND, f"digests {op} :delta gave message {message!r}"

    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert "touched" not in stored, f"a refused update still set touched: {stored!r}"
    assert sorted(stored["digests"]["BS"]) == sorted(digests), (
        f"refused arithmetic changed the binary set to {stored['digests']!r}"
    )
    assert stored["stock"] == {"N": "42"}, f"stock moved to {stored['stock']!r}"

    shrunk = ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="SET stock = stock - :delta",
        ExpressionAttributeValues={":delta": {"N": "2"}},
        ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert shrunk == {"stock": {"N": "40"}}, f"stock - 2 on a number gave {shrunk!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
