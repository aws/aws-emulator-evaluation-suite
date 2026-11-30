"""update-condition-ordering-comparator-with-list-operand-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-condition-ordering-comparator-with-list-operand-rejected"
GROUP = "condition-expression-types"
SERVICES = ["dynamodb"]


def _code_and_text(call):
    """The (code, message) pair a refused ``call`` raises; an accepted call fails here."""
    try:
        out = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


def _remove_table(ddb, name):
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An UpdateItem condition comparing a list attribute with <, <=, > or >= against a list
    value is refused for its operand type, while = on the same list and < on a number apply."""
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-lstcmp-")
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "player", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "player", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_table(ddb, name))
    ddb.get_waiter("table_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    key = {"player": {"S": "p-19"}}
    rounds = {"L": [{"N": "3"}, {"N": "11"}, {"S": "bonus"}]}
    ddb.put_item(TableName=name, Item={**key, "score_log": rounds, "stage_no": {"N": "4"}})

    ddb.update_item(
        TableName=name, Key=key,
        UpdateExpression="SET by_stage = :yes",
        ConditionExpression="stage_no < :ceiling",
        ExpressionAttributeValues={":yes": {"BOOL": True}, ":ceiling": {"N": "10"}},
    )

    refused = {}
    for i, op in enumerate(("<", "<=", ">", ">=")):
        refused[op] = _code_and_text(lambda op=op, i=i: ddb.update_item(
            TableName=name, Key=key,
            UpdateExpression=f"SET mark_{i} = :yes",
            ConditionExpression=f"score_log {op} :other",
            ExpressionAttributeValues={
                ":yes": {"BOOL": True}, ":other": {"L": [{"N": "3"}, {"N": "12"}]},
            },
        ))
    expected = {
        op: (
            "ValidationException",
            "1 validation error detected: Invalid ConditionExpression: Incorrect operand type"
            f" for operator or function; operator or function: {op}, operand type: L",
        )
        for op in ("<", "<=", ">", ">=")
    }
    assert refused == expected, f"ordering comparators on a list answered {refused!r}"

    ddb.update_item(
        TableName=name, Key=key,
        UpdateExpression="SET by_equal = :yes",
        ConditionExpression="score_log = :same",
        ExpressionAttributeValues={":yes": {"BOOL": True}, ":same": rounds},
    )

    item = ddb.get_item(TableName=name, Key=key, ConsistentRead=True)["Item"]
    marks = sorted(k for k in item if k.startswith("mark_"))
    assert marks == [], f"refused conditions still wrote {marks!r}"
    assert item.get("by_stage") == {"BOOL": True}, f"stage_no < 10 did not apply: {item!r}"
    assert item.get("by_equal") == {"BOOL": True}, f"score_log = same list did not apply: {item!r}"
    assert item["score_log"] == rounds, f"the list changed to {item['score_log']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
