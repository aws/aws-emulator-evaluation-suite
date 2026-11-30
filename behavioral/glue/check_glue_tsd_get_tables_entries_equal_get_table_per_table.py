"""glue-tsd-get-tables-entries-equal-get-table-per-table."""

from __future__ import annotations

import sys

from behavioral_harness import tags

CHECK = "glue-tsd-get-tables-entries-equal-get-table-per-table"
GROUP = "op-choice"
SERVICES = ["glue"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Every TableList entry from GetTables equals, field for field, GetTable's object for that table.
    Checked over a flat, a partitioned and a described table, since a summary-built listing would
    drop SerdeInfo, PartitionKeys or Description.
    """
    glue = ctx.client("glue")
    db = _database(ctx, _sql_name(ctx, "sim2real_tsd_op_"))
    loc = _location(ctx)
    names = [
        _table(ctx, db, _table_input("flat", loc)),
        _table(ctx, db, _table_input("parted", loc, PartitionKeys=[{"Name": "dt", "Type": "string"}])),
        _table(ctx, db, _table_input("described", loc, Description="three columns",
                                     Parameters={"classification": "csv", "EXTERNAL": "TRUE"})),
    ]
    listed = {t["Name"]: t for t in _all_tables(glue, db)}
    assert sorted(listed) == sorted(names), f"GetTables listed {sorted(listed)!r}, expected {sorted(names)!r}"
    for name in names:
        single = glue.get_table(DatabaseName=db, Name=name)["Table"]
        diff = sorted(k for k in set(single) | set(listed[name]) if single.get(k) != listed[name].get(k))
        assert diff == [], (
            f"table {name!r}: GetTables and GetTable disagree on {diff!r}: "
            f"listing={ {k: listed[name].get(k) for k in diff} !r} "
            f"get={ {k: single.get(k) for k in diff} !r}"
        )
    assert listed["parted"]["PartitionKeys"] == [{"Name": "dt", "Type": "string"}], (
        f"the listing reports PartitionKeys {listed['parted'].get('PartitionKeys')!r}"
    )
    assert listed["described"].get("Description") == "three columns", (
        f"the listing reports Description {listed['described'].get('Description')!r}"
    )


_INPUT_FORMAT = "org.apache.hadoop.mapred.TextInputFormat"
_OUTPUT_FORMAT = "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat"
_SERDE = "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe"

#: The three-column external table the scenario's estate declares: (name, type), in order.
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
