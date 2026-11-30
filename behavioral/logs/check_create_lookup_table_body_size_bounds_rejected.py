"""create-lookup-table-body-size-bounds-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-lookup-table-body-size-bounds-rejected"
GROUP = "lookup-tables"
SERVICES = ["logs"]

_MAX_BODY = 10485760


def _csv_of_length(total: int) -> str:
    """A header-led CSV of exactly ``total`` characters, in rows of about a kilobyte."""
    header = "rowid,payload\n"
    rows = [header]
    size = len(header)
    n = 0
    while size < total:
        room = total - size
        prefix = f"{n:08d},"
        if room <= 1024 + len(prefix) + 1:
            rows.append(prefix + "p" * (room - len(prefix) - 1) + "\n")
            size = total
        else:
            line = prefix + "p" * 1024 + "\n"
            rows.append(line)
            size += len(line)
        n += 1
    return "".join(rows)


def _table_name(ctx, label: str) -> str:
    return ctx.unique_name(f"sim2real_behav_lkb_{label}_").replace("-", "_")


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _created(ctx, logs, name: str, body: str) -> str:
    arn = logs.create_lookup_table(lookupTableName=name, tableBody=body)["lookupTableArn"]

    def _delete(table_arn=arn) -> None:
        try:
            logs.delete_lookup_table(lookupTableArn=table_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_delete)
    return arn


def _tables_with_prefix(logs, prefix: str) -> dict[str, str]:
    """Lookup table name to ARN for every table whose name starts with ``prefix``."""
    tables, token = {}, None
    while True:
        kwargs = {"lookupTableNamePrefix": prefix}
        if token:
            kwargs["nextToken"] = token
        try:
            page = logs.describe_lookup_tables(**kwargs)
        except ClientError as exc:
            # A prefix no table carries is answered as not found rather than an empty list.
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return tables
            raise
        tables.update({t["lookupTableName"]: t["lookupTableArn"] for t in page.get("lookupTables", [])})
        token = page.get("nextToken")
        if not token:
            return tables


def _guard_refused(ctx, logs, name: str) -> None:
    """Delete the table ``name`` should a create meant to be refused have made it."""

    def _sweep() -> None:
        for table_name, arn in _tables_with_prefix(logs, name).items():
            if table_name == name:
                try:
                    logs.delete_lookup_table(lookupTableArn=arn)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                        raise

    ctx.on_cleanup(_sweep)


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """CreateLookupTable stores a tableBody of exactly 10485760 characters intact and refuses
    one character more, creating no table; an empty tableBody is refused the same way.
    """
    logs = ctx.client("logs")
    raw = ctx.client("logs", config=Config(parameter_validation=False))

    at_max = _csv_of_length(_MAX_BODY)
    assert len(at_max) == _MAX_BODY, f"built a body of {len(at_max)} characters"
    max_name = _table_name(ctx, "max")
    max_arn = _created(ctx, logs, max_name, at_max)
    stored = logs.get_lookup_table(lookupTableArn=max_arn)
    assert stored["lookupTableName"] == max_name, f"stored name {stored['lookupTableName']!r}"
    assert len(stored["tableBody"]) == _MAX_BODY, (
        f"stored body has {len(stored['tableBody'])} characters, sent {_MAX_BODY}"
    )
    assert stored["tableBody"] == at_max, "the stored body differs from the body sent"
    listed = _tables_with_prefix(logs, max_name)
    assert listed == {max_name: max_arn}, (
        f"listing the created table's name returned {len(listed)} table(s), expected only that table"
    )

    over = at_max + "p"
    over_name = _table_name(ctx, "over")
    _guard_refused(ctx, logs, over_name)
    code, msg = _error(lambda: raw.create_lookup_table(lookupTableName=over_name, tableBody=over))
    assert code == "InvalidParameterException", f"a {len(over)}-character body gave {code!r}"
    assert msg == (
        "1 validation error detected: Value at 'tableBody' failed to satisfy constraint: "
        "Member must have length less than or equal to 10485760"
    ), f"over-limit body message was {msg!r}"
    code, _ = _error(lambda: logs.describe_lookup_tables(lookupTableNamePrefix=over_name))
    assert code == "ResourceNotFoundException", (
        f"listing the refused over table's name gave {code!r}, expected no table"
    )

    empty_name = _table_name(ctx, "empty")
    _guard_refused(ctx, logs, empty_name)
    code, msg = _error(lambda: raw.create_lookup_table(lookupTableName=empty_name, tableBody=""))
    assert code == "InvalidParameterException", f"an empty body gave {code!r}"
    assert msg == (
        "1 validation error detected: Value at 'tableBody' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1"
    ), f"empty body message was {msg!r}"
    code, _ = _error(lambda: logs.describe_lookup_tables(lookupTableNamePrefix=empty_name))
    assert code == "ResourceNotFoundException", (
        f"listing the refused empty table's name gave {code!r}, expected no table"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
