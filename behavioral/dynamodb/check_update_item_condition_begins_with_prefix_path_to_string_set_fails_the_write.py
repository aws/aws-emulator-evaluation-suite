"""update-item-condition-begins-with-prefix-path-to-string-set-fails-the-write."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-begins-with-prefix-path-to-string-set-fails-the-write"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retire_table(ddb, table: str) -> None:
    ddb.delete_table(TableName=table)
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _caught(call):
    """(code, message) raised by ``call``; a call that succeeds raises AssertionError."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to fail but returned {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A begins_with prefix operand that is a path to a stored String Set is evaluated, not parsed:
    the condition is false and the write fails it, while a path to a matching String applies.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bwsetpath-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _retire_table(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"id": {"S": "host-11"}}
    seeded = {
        **key,
        "hostname": {"S": "alpha.internal"},
        "starts": {"SS": ["al", "be"]},
        "lead": {"S": "al"},
        "hits": {"N": "0"},
    }
    ddb.put_item(TableName=table, Item=seeded)

    def hit_if(prefix_attr: str):
        return ddb.update_item(
            TableName=table, Key=key,
            UpdateExpression="SET #h = #h + :one",
            ConditionExpression="begins_with(#host, #pre)",
            ExpressionAttributeNames={"#h": "hits", "#host": "hostname", "#pre": prefix_attr},
            ExpressionAttributeValues={":one": {"N": "1"}},
            ReturnValues="UPDATED_NEW",
        )

    got = _caught(lambda: hit_if("starts"))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"begins_with(hostname, <String Set path>) answered {got!r}"
    )
    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert stored["hits"] == {"N": "0"}, f"the failed update moved hits to {stored['hits']!r}"

    applied = hit_if("lead")
    assert applied["Attributes"] == {"hits": {"N": "1"}}, (
        f"begins_with(hostname, <String path 'al'>) returned {applied!r}"
    )
    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert sorted(stored["starts"]["SS"]) == ["al", "be"] and stored["hits"] == {"N": "1"}, (
        f"after one failed and one applied update the item reads {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
