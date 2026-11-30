"""transact-write-items-update-table-name-over-1024-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'transact-write-items-update-table-name-over-1024-rejected'
GROUP = 'validation'
SERVICES = ['dynamodb']


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {out!r}")


def _drop_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


def _bump(table: str) -> list:
    return [{"Update": {
        "TableName": table,
        "Key": {"id": {"S": "acct"}},
        "UpdateExpression": "SET tally = tally + :one",
        "ExpressionAttributeValues": {":one": {"N": "1"}},
    }}]


def _tally(ddb, table: str) -> str:
    got = ddb.get_item(TableName=table, Key={"id": {"S": "acct"}}, ConsistentRead=True)
    assert "Item" in got, f"the acct item vanished from {table}: {got!r}"
    return got["Item"]["tally"]["N"]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A TransactWriteItems Update whose TableName is 1025 characters is refused on the length
    bound before any lookup and applies nothing; the same update on the real table applies once.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-txname-")

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    ddb.put_item(TableName=table, Item={"id": {"S": "acct"}, "tally": {"N": "7"}})

    long_name = "q" * 1025
    got = _refusal(lambda: ddb.transact_write_items(TransactItems=_bump(long_name)))
    want = (
        "ValidationException",
        "1 validation error detected: Value at "
        "'TransactItems.0.member.Update.TableName' failed to satisfy constraint: "
        "Member must have length less than or equal to 1024",
    )
    assert got[0] == want[0] and got == want, (
        f"1025-character TableName: expected {want[0]!r} with the length message, "
        f"got {got[0]!r}: {got[1][:300]!r}"
    )
    assert _tally(ddb, table) == "7", "the refused transaction changed the tally"

    ddb.transact_write_items(TransactItems=_bump(table))
    tally = _tally(ddb, table)
    assert tally == "8", f"the transaction on the real table left tally {tally!r}, expected '8'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
