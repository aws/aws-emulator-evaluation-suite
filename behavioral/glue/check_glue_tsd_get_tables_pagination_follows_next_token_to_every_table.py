"""glue-tsd-get-tables-pagination-follows-next-token-to-every-table."""

from __future__ import annotations

import sys

from behavioral_harness import tags

CHECK = "glue-tsd-get-tables-pagination-follows-next-token-to-every-table"
GROUP = "pagination"
SERVICES = ["glue"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetTables with MaxResults=2 over five tables pages 2, 2, 1, every page but the last carries
    a NextToken, and the union is the five tables exactly once each."""
    glue = ctx.client("glue")
    db = _database(ctx, _sql_name(ctx, "sim2real_tsd_pg_"))
    loc = _location(ctx)
    names = sorted(_table(ctx, db, _table_input(f"part_{i}", loc)) for i in range(5))

    sizes: list[int] = []
    tokens: list[bool] = []
    seen: list[str] = []
    token = None
    for _ in range(10):
        extra = {"NextToken": token} if token else {}
        page = glue.get_tables(DatabaseName=db, MaxResults=2, **extra)
        sizes.append(len(page["TableList"]))
        seen.extend(t["Name"] for t in page["TableList"])
        token = page.get("NextToken")
        tokens.append(bool(token))
        if not token:
            break
    assert sizes == [2, 2, 1], f"MaxResults=2 over five tables paged {sizes!r}, expected [2, 2, 1]"
    assert tokens == [True, True, False], (
        f"NextToken presence per page was {tokens!r}; only the last page may omit it"
    )
    assert sorted(seen) == names, f"the pages listed {sorted(seen)!r}, expected {names!r}"
    assert len(seen) == len(set(seen)), f"a table appeared on two pages: {seen!r}"

    whole = glue.get_tables(DatabaseName=db, MaxResults=100)
    assert sorted(t["Name"] for t in whole["TableList"]) == names and "NextToken" not in whole, (
        f"one MaxResults=100 page listed {sorted(t['Name'] for t in whole['TableList'])!r} "
        f"with NextToken={whole.get('NextToken')!r}"
    )


_INPUT_FORMAT = "org.apache.hadoop.mapred.TextInputFormat"
_OUTPUT_FORMAT = "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat"
_SERDE = "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe"

#: The three-column external table schema: (name, type), in order.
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


def _error_code(fn) -> str:
    """The AWS error code fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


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
