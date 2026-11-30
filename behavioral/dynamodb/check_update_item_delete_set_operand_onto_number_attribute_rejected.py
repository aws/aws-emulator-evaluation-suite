"""update-item-delete-set-operand-onto-number-attribute-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-delete-set-operand-onto-number-attribute-rejected"
GROUP = "update-expression-types"
SERVICES = ["dynamodb"]

_WRONG_TYPE = "An operand in the update expression has an incorrect data type"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises, quoting the answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the update was expected to be refused but it returned {answer!r}")


def _drop_table(ddb, name):
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """DELETE of a Number Set operand from an attribute stored as a Number is refused and leaves
    the item unchanged, while the same operand deleted from a Number Set attribute subtracts it.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-numdel-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": max(5, int(_time_left(ctx) // 4))}
    )

    key = {"id": {"S": "row-1"}}
    stored = {**key, "score": {"N": "5"}, "picks": {"NS": ["5", "7"]}}
    ddb.put_item(TableName=table, Item=stored)
    operand = {":drop": {"NS": ["5"]}}

    code, message = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="DELETE score :drop",
        ExpressionAttributeValues=operand,
    ))
    assert (code, message) == ("ValidationException", _WRONG_TYPE), (
        f"DELETE score :drop with score stored as N answered {(code, message)!r}, expected "
        f"('ValidationException', {_WRONG_TYPE!r})"
    )

    code, message = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="DELETE #s :drop",
        ExpressionAttributeNames={"#s": "score"}, ExpressionAttributeValues=operand,
    ))
    assert (code, message) == ("ValidationException", _WRONG_TYPE), (
        f"DELETE #s :drop through a name placeholder for the N attribute answered "
        f"{(code, message)!r}, expected ('ValidationException', {_WRONG_TYPE!r})"
    )

    after_refusal = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert after_refusal["score"] == {"N": "5"}, (
        f"the refused DELETE changed score to {after_refusal['score']!r}, expected N 5"
    )
    assert set(after_refusal["picks"]["NS"]) == {"5", "7"}, (
        f"the refused DELETE changed picks to {after_refusal['picks']!r}, expected NS {{5, 7}}"
    )
    assert set(after_refusal) == {"id", "score", "picks"}, (
        f"the item's attributes after the refusal are {sorted(after_refusal)!r}"
    )

    # The legal neighbour: the identical placeholder form and operand against the Number Set.
    applied = ddb.update_item(
        TableName=table, Key=key, UpdateExpression="DELETE #p :drop",
        ExpressionAttributeNames={"#p": "picks"}, ExpressionAttributeValues=operand,
        ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert applied == {"picks": {"NS": ["7"]}}, (
        f"DELETE #p :drop with #p naming an NS attribute returned {applied!r}, expected NS [7]"
    )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final == {**key, "score": {"N": "5"}, "picks": {"NS": ["7"]}}, (
        f"the item after the accepted DELETE is {final!r}, expected score 5 and picks [7]"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
