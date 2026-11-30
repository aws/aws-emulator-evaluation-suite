"""partiql-empty-parameter-list-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "partiql-empty-parameter-list-rejected"
GROUP = "partiql-validation"
SERVICES = ["dynamodb"]


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the refused call; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _drop_table(ddb, name: str) -> None:
    """Delete ``name`` once it is ACTIVE and wait until it is gone; absent already is fine."""
    try:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
    except ClientError as err:
        if err.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if status != "DELETING":
        ddb.get_waiter("table_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
        )
        ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A PartiQL Parameters list must hold at least one value: an empty list is refused on
    ExecuteStatement, BatchExecuteStatement and ExecuteTransaction and writes nothing, while
    the same INSERT with Parameters omitted, and a one-value list, both work."""
    ddb = ctx.client("dynamodb")
    # The SDK enforces the list minimum itself; this client lets the service answer.
    wire = ctx.client("dynamodb", config=Config(parameter_validation=False))
    table = ctx.unique_name("sim2real-pqlp-")

    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=table: _drop_table(ddb, n))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    ddb.put_item(TableName=table, Item={"pk": {"S": "seed"}, "colour": {"S": "teal"}})

    insert = f"INSERT INTO \"{table}\" VALUE {{'pk': 'fresh', 'colour': 'amber'}}"

    got = _refusal(lambda: wire.execute_statement(Statement=insert, Parameters=[]))
    want = (
        "ValidationException",
        "1 validation error detected: Value '[]' at 'parameters' failed to satisfy constraint:"
        " Member must have length greater than or equal to 1",
    )
    assert got == want, f"ExecuteStatement with Parameters=[] gave {got!r}, expected {want!r}"

    got = _refusal(lambda: wire.batch_execute_statement(
        Statements=[{"Statement": insert, "Parameters": []}]
    ))
    want = (
        "ValidationException",
        "1 validation error detected: Value '[]' at 'statements.1.member.parameters' failed to"
        " satisfy constraint: Member must have length greater than or equal to 1",
    )
    assert got == want, f"BatchExecuteStatement with Parameters=[] gave {got!r}, expected {want!r}"

    got = _refusal(lambda: wire.execute_transaction(
        TransactStatements=[{"Statement": insert, "Parameters": []}]
    ))
    want = (
        "ValidationException",
        "1 validation error detected: Value '[]' at 'transactStatements.1.member.parameters'"
        " failed to satisfy constraint: Member must have length greater than or equal to 1",
    )
    assert got == want, f"ExecuteTransaction with Parameters=[] gave {got!r}, expected {want!r}"

    absent = ddb.get_item(TableName=table, Key={"pk": {"S": "fresh"}}, ConsistentRead=True)
    assert "Item" not in absent, f"a refused INSERT still wrote an item: {absent['Item']!r}"

    # The legal neighbour: the identical statement with the list left out.
    ddb.execute_statement(Statement=insert)
    written = ddb.get_item(TableName=table, Key={"pk": {"S": "fresh"}}, ConsistentRead=True)
    assert written.get("Item") == {"pk": {"S": "fresh"}, "colour": {"S": "amber"}}, (
        f"the INSERT without Parameters left item {written.get('Item')!r}"
    )

    # The boundary: exactly one parameter binds its placeholder.
    found = ddb.execute_statement(
        Statement=f"SELECT colour FROM \"{table}\" WHERE pk = ?",
        Parameters=[{"S": "seed"}],
        ConsistentRead=True,
    )
    assert found["Items"] == [{"colour": {"S": "teal"}}], (
        f"a one-parameter SELECT returned {found['Items']!r}, expected the seed item's colour"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
