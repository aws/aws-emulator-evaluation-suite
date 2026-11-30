"""list-tables-exclusive-start-name-outside-pattern-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-tables-exclusive-start-name-outside-pattern-rejected'
GROUP = 'table-listing'
SERVICES = ['dynamodb']


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success is a failure of its own."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"ListTables was expected to be refused but was accepted: {answer!r}")


def _drop_table(ddb, table: str) -> None:
    """Delete the table and wait until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 100}
    )


def _names_after(ddb, start: str | None) -> list[str]:
    """Every table name ListTables pages through, starting after ``start`` when given."""
    names: list[str] = []
    kwargs: dict = {"Limit": 100}
    if start is not None:
        kwargs["ExclusiveStartTableName"] = start
    while True:
        page = ddb.list_tables(**kwargs)
        names.extend(page["TableNames"])
        if "LastEvaluatedTableName" not in page:
            return names
        kwargs["ExclusiveStartTableName"] = page["LastEvaluatedTableName"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListTables refuses an ExclusiveStartTableName holding '#', while the same name with '-'
    is accepted, and paging from the check's own table name never returns that table.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ltstart-")

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "k", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "k", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    bad = f"{table}#a"
    got = _refusal(lambda: ddb.list_tables(ExclusiveStartTableName=bad))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{bad}' at 'exclusiveStartTableName' failed to "
        "satisfy constraint: Member must satisfy regular expression pattern: [a-zA-Z0-9_.-]+",
    ), f"a start name holding '#' gave {got!r}"

    neighbour = f"{table}-a"
    after_neighbour = _names_after(ddb, neighbour)
    assert table not in after_neighbour, (
        "paging after a name that sorts after the table still returned the table"
    )

    everything = _names_after(ddb, None)
    assert table in everything, "the table is missing from an unstarted ListTables listing"

    after_own = _names_after(ddb, table)
    assert table not in after_own, "paging after the table's own name returned the table itself"

    before_own = _names_after(ddb, table[:-1])
    assert table in before_own, (
        "paging after a prefix of the table's name did not reach the table"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
