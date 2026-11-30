"""glue-tsd-get-tables-forged-next-token-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "glue-tsd-get-tables-forged-next-token-rejected"
GROUP = "type-boundary"
SERVICES = ["glue"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A NextToken is a replayable cursor, not a single-use ticket: reading it twice returns the
    same page both times. A NextToken the service never issued is rejected with
    InvalidInputException: Invalid token value, the same refusal a token valid elsewhere gets."""
    glue = ctx.client("glue")
    db = _database(ctx, _sql_name(ctx, "sim2real_tsd_tok_"))
    loc = _location(ctx)
    for t in ("first", "second"):
        _table(ctx, db, _table_input(t, loc))

    page1 = glue.get_tables(DatabaseName=db, MaxResults=1)
    assert len(page1["TableList"]) == 1 and page1.get("NextToken"), (
        f"MaxResults=1 over two tables returned {[t['Name'] for t in page1['TableList']]!r} "
        f"with NextToken={page1.get('NextToken')!r}"
    )
    token = page1["NextToken"]
    page2 = glue.get_tables(DatabaseName=db, MaxResults=1, NextToken=token)
    both = sorted(t["Name"] for t in page1["TableList"] + page2["TableList"])
    assert both == ["first", "second"], f"the issued token continued the listing to {both!r}"

    replay = glue.get_tables(DatabaseName=db, MaxResults=1, NextToken=token)
    assert [t["Name"] for t in replay["TableList"]] == [t["Name"] for t in page2["TableList"]], (
        f"replaying the same NextToken returned {[t['Name'] for t in replay['TableList']]!r}, "
        f"expected the identical page {[t['Name'] for t in page2['TableList']]!r} again"
    )
    assert replay.get("NextToken") == page2.get("NextToken"), (
        f"replaying the same NextToken changed the trailing token from {page2.get('NextToken')!r} "
        f"to {replay.get('NextToken')!r}"
    )

    forged = "forged-token-0000"
    error = _error(lambda: glue.get_tables(DatabaseName=db, NextToken=forged))
    got = (error["Code"], error["Message"])
    expected = ("InvalidInputException", "Invalid token value")
    assert got == expected, f"GetTables with a forged NextToken returned {got!r}, expected {expected!r}"


_INPUT_FORMAT = "org.apache.hadoop.mapred.TextInputFormat"
_OUTPUT_FORMAT = "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat"
_SERDE = "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe"

#: The three-column external table the check declares: (name, type), in order.
_ESTATE_COLUMNS = (("id", "bigint"), ("name", "string"), ("created_date", "date"))


def _sql_name(ctx, prefix: str) -> str:
    """A Glue/Athena identifier: lowercase, underscores only."""
    return ctx.unique_name(prefix).replace("-", "_").lower()


def _location(ctx) -> str:
    """An S3 location under a tokenised bucket name. The catalog stores it as a string and never
    dereferences it, so no bucket is created."""
    return f"s3://{ctx.unique_name('sim2real-tsd-loc-').lower()}/data/"


def _table_input(name: str, location: str, columns=_ESTATE_COLUMNS, **extra) -> dict:
    ti = {
        "Name": name,
        "TableType": "EXTERNAL_TABLE",
        "StorageDescriptor": {
            "Columns": [{"Name": n, "Type": t} for n, t in columns],
            "Location": location,
            "InputFormat": _INPUT_FORMAT,
            "OutputFormat": _OUTPUT_FORMAT,
            "SerdeInfo": {"SerializationLibrary": _SERDE},
        },
    }
    ti.update(extra)
    return ti


def _database(ctx, name: str, **extra) -> str:
    """Create a database and register its delete (which cascades to its tables) immediately."""
    glue = ctx.client("glue")
    glue.create_database(DatabaseInput={"Name": name, **extra}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _drop_database(ctx, name))
    return name


def _drop_database(ctx, name: str) -> None:
    from botocore.exceptions import ClientError

    try:
        ctx.client("glue").delete_database(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFoundException":
            raise RuntimeError(f"could not delete database {name}: {exc}") from exc


def _table(ctx, db: str, table_input: dict) -> str:
    """Create a table and register its delete immediately."""
    ctx.client("glue").create_table(DatabaseName=db, TableInput=table_input)
    name = table_input["Name"]
    ctx.on_cleanup(lambda: _drop_table(ctx, db, name))
    return name


def _drop_table(ctx, db: str, name: str) -> None:
    from botocore.exceptions import ClientError

    try:
        ctx.client("glue").delete_table(DatabaseName=db, Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFoundException":
            raise RuntimeError(f"could not delete table {db}.{name}: {exc}") from exc


def _error(fn) -> dict:
    """The AWS error response fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"the call succeeded and returned {result!r}; real AWS rejects it")


def _all_tables(glue, db: str, **kwargs) -> list[dict]:
    """Every TableList entry, following NextToken by hand."""
    out: list[dict] = []
    token = None
    while True:
        extra = {"NextToken": token} if token else {}
        page = glue.get_tables(DatabaseName=db, **kwargs, **extra)
        out.extend(page["TableList"])
        token = page.get("NextToken")
        if not token:
            return out


def _schema(table: dict) -> list[tuple[str, str]]:
    return [(c["Name"], c["Type"]) for c in table["StorageDescriptor"]["Columns"]]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
