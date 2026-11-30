"""update-item-condition-ordering-on-boolean-operand-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-ordering-on-boolean-operand-rejected"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

ORDERING_OPERATORS = ("<", "<=", ">", ">=")


def _bool_operand_message(operator: str) -> str:
    return (
        "1 validation error detected: Invalid ConditionExpression: "
        "Incorrect operand type for operator or function; "
        f"operator or function: {operator}, operand type: BOOL"
    )


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the update was expected to be refused but succeeded: {answer!r}")


def _drop_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _stored(ddb, table: str, key: dict) -> dict:
    return ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item", {})


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """UpdateItem refuses <, <=, > and >= on a BOOL operand in its condition, naming the operator,
    and writes nothing; = and <> on the same BOOL attribute are evaluated and gate the write.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-boolcmp-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    key = {"pk": {"S": "flagged"}}
    ddb.put_item(TableName=table, Item={**key, "enabled": {"BOOL": True}, "step": {"N": "0"}})

    # Legal neighbours: equality and inequality are the comparisons a BOOL admits.
    ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="SET step = :one",
        ConditionExpression="enabled = :yes",
        ExpressionAttributeValues={":one": {"N": "1"}, ":yes": {"BOOL": True}},
    )
    ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="SET step = :two",
        ConditionExpression="enabled <> :no",
        ExpressionAttributeValues={":two": {"N": "2"}, ":no": {"BOOL": False}},
    )
    after_controls = _stored(ddb, table, key)
    assert after_controls.get("step") == {"N": "2"}, (
        f"= and <> on a true BOOL should both have allowed their writes; step is "
        f"{after_controls.get('step')!r}"
    )

    # A false equality on the BOOL is evaluated, not ignored: it blocks its write.
    blocked = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="SET step = :three",
        ConditionExpression="enabled = :no",
        ExpressionAttributeValues={":three": {"N": "3"}, ":no": {"BOOL": False}},
    ))
    want_blocked = ("ConditionalCheckFailedException", "The conditional request failed")
    assert blocked == want_blocked, (
        f"enabled = false on a true BOOL: expected {want_blocked!r}, got {blocked!r}"
    )
    after_blocked = _stored(ddb, table, key)
    assert after_blocked.get("step") == {"N": "2"}, (
        f"a failed = condition on a BOOL wrote step={after_blocked.get('step')!r}; expected 2"
    )

    for operator in ORDERING_OPERATORS:
        got = _refusal(lambda op=operator: ddb.update_item(
            TableName=table, Key=key,
            UpdateExpression="SET step = :nine",
            ConditionExpression=f"enabled {op} :yes",
            ExpressionAttributeValues={":nine": {"N": "9"}, ":yes": {"BOOL": True}},
        ))
        want = ("ValidationException", _bool_operand_message(operator))
        assert got == want, f"enabled {operator} :yes: expected {want!r}, got {got!r}"

    final = _stored(ddb, table, key)
    assert final.get("step") == {"N": "2"}, (
        f"a refused ordering comparison wrote step={final.get('step')!r}; expected 2"
    )
    assert final.get("enabled") == {"BOOL": True}, f"enabled changed: {final.get('enabled')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
