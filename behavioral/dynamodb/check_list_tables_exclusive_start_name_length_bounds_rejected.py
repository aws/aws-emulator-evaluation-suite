"""list-tables-exclusive-start-name-length-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-tables-exclusive-start-name-length-bounds-rejected'
GROUP = 'listing'
SERVICES = ['dynamodb']


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"ListTables was accepted but must be refused; it listed {len(out.get('TableNames', []))} names")


def _drop_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _reaches(ddb, start: str, wanted: str) -> bool:
    """Walk ListTables from ``start`` until ``wanted`` appears or the names sort past it."""
    cursor = start
    for _ in range(25):
        page = ddb.list_tables(ExclusiveStartTableName=cursor, Limit=100)
        names = page["TableNames"]
        assert all(n > start for n in names), f"a page resumed at or before {start!r}: {names[:3]!r}"
        if wanted in names:
            return True
        if any(n > wanted for n in names) or "LastEvaluatedTableName" not in page:
            return False
        cursor = page["LastEvaluatedTableName"]
    raise AssertionError(f"ListTables from {start!r} did not reach or pass {wanted!r} in 25 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListTables resumes after an ExclusiveStartTableName of 3 or 255 characters, which need not name
    a table; a 2- or 256-character start name is refused as a length violation.
    """
    ddb = ctx.client("dynamodb")
    # The service, not the SDK, must judge the under-length start name.
    raw = ctx.client("dynamodb", config=Config(parameter_validation=False))
    table = ctx.unique_name("sim2real-ddb-ltstart-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    # A table still being created refuses DeleteTable, so the teardown needs it ACTIVE first.
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    assert table[-1] > "-", f"the table name must end above '-' to build a cursor before it: {table!r}"
    # A 255-character name that sorts immediately before the table: its prefix, then '-' padding.
    longest = (table[:-1] + "-" * 255)[:255]
    assert len(longest) == 255 and longest < table, f"cursor of {len(longest)} chars does not precede the table"

    deadline = time.monotonic() + 60
    while True:
        first = ddb.list_tables(ExclusiveStartTableName=longest, Limit=1)["TableNames"]
        if first == [table]:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"a 255-character start name before the table listed {first!r}, not [{table!r}]")
        time.sleep(2)

    assert _reaches(ddb, "sim", table), f"ListTables from the 3-character start 'sim' never listed {table!r}"

    short = _refusal(lambda: raw.list_tables(ExclusiveStartTableName="si"))
    want_short = (
        "ValidationException",
        "1 validation error detected: Value 'si' at 'exclusiveStartTableName' failed to satisfy "
        "constraint: Member must have length greater than or equal to 3",
    )
    assert short == want_short, f"a 2-character start name gave {short!r}, expected {want_short!r}"

    too_long = longest + "-"
    over = _refusal(lambda: ddb.list_tables(ExclusiveStartTableName=too_long))
    want_over = (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at 'exclusiveStartTableName' failed to "
        "satisfy constraint: Member must have length less than or equal to 255",
    )
    assert over == want_over, (
        f"a 256-character start name gave code {over[0]!r} and a {len(over[1])}-character message; "
        f"expected {want_over[0]!r} with the 255 length constraint"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
