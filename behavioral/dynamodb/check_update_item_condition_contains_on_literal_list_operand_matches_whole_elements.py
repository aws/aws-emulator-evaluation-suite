"""update-item-condition-contains-on-literal-list-operand-matches-whole-elements."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-contains-on-literal-list-operand-matches-whole-elements"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

_NOT_HELD = ("ConditionalCheckFailedException", "The conditional request failed")


def _teardown(undo, *not_found: str):
    """Cleanup that re-raises any delete failure other than the given not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_and_wait(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _declined(call) -> tuple:
    """(code, message) of the error ``call`` raises; an accepted write raises naming its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the conditional write was accepted: {answer!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """contains() accepts a List value as its first operand and holds only for a whole element of
    the same type: a String, a Number and a Map element match; a prefix or the number as a String
    do not.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-litlist-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "route", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "route", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _delete_and_wait(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"route": {"S": "north-loop"}}
    ddb.put_item(TableName=table, Item={**key, "hits": {"L": []}})
    stops = {"L": [{"S": "harbour"}, {"N": "42"}, {"M": {"gate": {"S": "b"}}}]}

    def note(needle: dict, label: str):
        return ddb.update_item(
            TableName=table, Key=key,
            UpdateExpression="SET hits = list_append(hits, :mark)",
            ConditionExpression="contains(:stops, :needle)",
            ExpressionAttributeValues={":stops": stops, ":needle": needle,
                                       ":mark": {"L": [{"S": label}]}},
        )

    def hits() -> list:
        item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
        return [entry["S"] for entry in item["hits"]["L"]]

    for label, needle in (("string", {"S": "harbour"}), ("number", {"N": "42"}),
                          ("map", {"M": {"gate": {"S": "b"}}})):
        note(needle, label)
    matched = hits()
    assert matched == ["string", "number", "map"], (
        f"contains on the List value matched {matched!r}, expected string, number and map in order"
    )

    for label, needle in (("a prefix of an element", {"S": "harb"}),
                          ("the number as a String", {"S": "42"})):
        got = _declined(lambda n=needle, lab=label: note(n, lab))
        assert got == _NOT_HELD, f"contains on the List value with {label} answered {got!r}"
    unchanged = hits()
    assert unchanged == ["string", "number", "map"], (
        f"the failed contains conditions still changed hits to {unchanged!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
