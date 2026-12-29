"""transact-write-items-begins-with-number-set-operand-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-write-items-begins-with-number-set-operand-rejected"
GROUP = "transaction-conditions"
SERVICES = ["dynamodb"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the transaction was expected to be refused but returned {out!r}")


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """TransactWriteItems refuses an Update whose begins_with operand is a Number Set with
    ValidationException and writes neither action; a String operand commits both.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_TransactWriteItems.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-txbw-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "route", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "route", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _drop_table(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )

    line = {"route": {"S": "line-7"}, "code": {"S": "7X-north"}, "open": {"BOOL": False}}
    ddb.put_item(TableName=table, Item=line)
    log_key = {"route": {"S": "log-line-7"}}

    def open_line(prefix: dict):
        return ddb.transact_write_items(TransactItems=[
            {"Put": {"TableName": table, "Item": {**log_key, "event": {"S": "opened"}}}},
            {"Update": {
                "TableName": table,
                "Key": {"route": line["route"]},
                "UpdateExpression": "SET #open = :yes",
                "ConditionExpression": "begins_with(#code, :pre)",
                "ExpressionAttributeNames": {"#open": "open", "#code": "code"},
                "ExpressionAttributeValues": {":yes": {"BOOL": True}, ":pre": prefix},
            }},
        ])

    got = _refusal(lambda: open_line({"NS": ["7"]}))
    assert got == (
        "ValidationException",
        "Invalid ConditionExpression: Incorrect operand type for operator or function; "
        "operator or function: begins_with, operand type: NS",
    ), f"begins_with with a Number Set operand in a transaction answered {got!r}"

    kept = ddb.get_item(TableName=table, Key={"route": line["route"]}, ConsistentRead=True)
    assert kept.get("Item") == line, f"the refused transaction changed the item: {kept.get('Item')!r}"
    no_log = ddb.get_item(TableName=table, Key=log_key, ConsistentRead=True)
    assert "Item" not in no_log, f"the refused transaction wrote its Put: {no_log.get('Item')!r}"

    # The legal neighbour: a String prefix of the String attribute commits both actions.
    open_line({"S": "7X"})
    opened = ddb.get_item(TableName=table, Key={"route": line["route"]}, ConsistentRead=True)
    assert opened.get("Item") == {**line, "open": {"BOOL": True}}, (
        f"the committed Update left {opened.get('Item')!r}"
    )
    log = ddb.get_item(TableName=table, Key=log_key, ConsistentRead=True)
    assert log.get("Item") == {**log_key, "event": {"S": "opened"}}, (
        f"the committed Put reads {log.get('Item')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
