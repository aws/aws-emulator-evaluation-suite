"""update-item-set-arithmetic-onto-null-attribute-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-set-arithmetic-onto-null-attribute-rejected"
GROUP = "update-expression-types"
SERVICES = ["dynamodb"]

_WRONG_TYPE = "An operand in the update expression has an incorrect data type"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _refused_with(call):
    """(code, message) of the ClientError ``call`` raises; an accepted call raises instead."""
    try:
        outcome = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the arithmetic was expected to be refused but it returned {outcome!r}")


def _remove_table(ddb, name):
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """SET arithmetic reading an attribute stored as NULL is refused for + and - alike and leaves
    the item unchanged; once that attribute holds a Number, both refused forms apply.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-nullmath-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _remove_table(ddb, t))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": max(5, int(_time_left(ctx) // 4))}
    )

    key = {"id": {"S": "gauge-row"}}
    ddb.put_item(TableName=table, Item={**key, "needle": {"NULL": True}, "tally": {"N": "10"}})
    step = {":step": {"N": "3"}}

    for expression in ("SET needle = needle + :step", "SET #n = :step - #n"):
        names = {"ExpressionAttributeNames": {"#n": "needle"}} if "#n" in expression else {}
        code, message = _refused_with(lambda e=expression, n=names: ddb.update_item(
            TableName=table, Key=key, UpdateExpression=e, ExpressionAttributeValues=step, **n,
        ))
        assert (code, message) == ("ValidationException", _WRONG_TYPE), (
            f"{expression!r} with needle stored as NULL answered {(code, message)!r}, expected "
            f"('ValidationException', {_WRONG_TYPE!r})"
        )

    untouched = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert untouched == {**key, "needle": {"NULL": True}, "tally": {"N": "10"}}, (
        f"the refused arithmetic changed the item to {untouched!r}"
    )

    # The legal neighbour: the identical arithmetic on a Number attribute of the same item.
    bumped = ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET tally = tally + :step",
        ExpressionAttributeValues=step, ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert bumped == {"tally": {"N": "13"}}, (
        f"SET tally = tally + :step on N 10 returned {bumped!r}, expected tally N 13"
    )

    # Replacing the NULL with a Number makes the refused increment legal.
    ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET needle = :step",
        ExpressionAttributeValues=step,
    )
    raised = ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET needle = needle + :step",
        ExpressionAttributeValues=step, ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert raised == {"needle": {"N": "6"}}, (
        f"SET needle = needle + :step after needle became N 3 returned {raised!r}, expected N 6"
    )

    # The refused subtraction through a name placeholder now applies too: 3 - 6.
    lowered = ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET #n = :step - #n",
        ExpressionAttributeNames={"#n": "needle"}, ExpressionAttributeValues=step,
        ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert lowered == {"needle": {"N": "-3"}}, (
        f"SET #n = :step - #n with #n naming needle N 6 returned {lowered!r}, expected N -3"
    )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final == {**key, "needle": {"N": "-3"}, "tally": {"N": "13"}}, (
        f"the item after the accepted updates is {final!r}, expected needle -3 and tally 13"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
