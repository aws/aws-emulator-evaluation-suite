"""batch-execute-statement-empty-parameters-list-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-execute-statement-empty-parameters-list-rejected"
GROUP = "partiql"
SERVICES = ["dynamodb"]


def _refusal(call) -> tuple[str, str]:
    """Code and message of the ClientError ``call`` raises; an accepted call is a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _drop(ddb, name: str) -> None:
    """Delete one table and wait until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _until_active(ddb, name: str) -> None:
    """Poll DescribeTable until the table is ACTIVE; raise with the last status otherwise."""
    status = None
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        time.sleep(2)
    raise AssertionError(f"table never reached ACTIVE; last status {status!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """BatchExecuteStatement refuses a statement carrying an empty Parameters list and writes
    nothing, while the same literal INSERT with Parameters omitted is executed and stored.
    """
    ddb = ctx.client("dynamodb")
    # The SDK refuses an empty list itself; the service must refuse it too.
    raw = ctx.client("dynamodb", config=Config(parameter_validation=False))
    table = ctx.unique_name("sim2real-bespar-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _drop(ddb, name))
    _until_active(ddb, table)

    insert = f"INSERT INTO \"{table}\" VALUE {{'id': 'lit-1', 'note': 'literal'}}"
    got = _refusal(lambda: raw.batch_execute_statement(
        Statements=[{"Statement": insert, "Parameters": []}]
    ))
    expected = (
        "ValidationException",
        "1 validation error detected: Value '[]' at 'statements.1.member.parameters' failed to "
        "satisfy constraint: Member must have length greater than or equal to 1",
    )
    assert got == expected, f"empty Parameters list: expected {expected!r}, got {got!r}"
    before = ddb.get_item(TableName=table, Key={"id": {"S": "lit-1"}}, ConsistentRead=True)
    assert "Item" not in before, f"the refused batch still wrote the item: {before['Item']!r}"

    answer = raw.batch_execute_statement(Statements=[{"Statement": insert}])
    results = answer["Responses"]
    assert len(results) == 1 and "Error" not in results[0], (
        f"the INSERT with Parameters omitted was not executed: {results!r}"
    )
    after = ddb.get_item(TableName=table, Key={"id": {"S": "lit-1"}}, ConsistentRead=True)
    assert after.get("Item") == {"id": {"S": "lit-1"}, "note": {"S": "literal"}}, (
        f"after the accepted INSERT the stored item is {after.get('Item')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
