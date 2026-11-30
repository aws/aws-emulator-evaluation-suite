"""glue-tsd-external-table-schema-round-trips-with-catalog-defaults."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "glue-tsd-external-table-schema-round-trips-with-catalog-defaults"
GROUP = "catalog-round-trip"
SERVICES = ["glue"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A three-column external table round-trips through GetTable with its column order and
    storage descriptor, the catalog fills in its documented defaults, and fields never sent
    (PartitionKeys, Description, Parameters, Owner) stay absent rather than invented as empty.
    """
    glue = ctx.client("glue")
    db = _database(ctx, _sql_name(ctx, "sim2real_tsd_rt_"))
    location = _location(ctx)
    name = _table(ctx, db, _table_input("sample_data", location))

    table = glue.get_table(DatabaseName=db, Name=name)["Table"]
    assert (table["Name"], table["DatabaseName"]) == (name, db), (
        f"GetTable returned {(table['Name'], table['DatabaseName'])!r}, expected {(name, db)!r}"
    )
    assert table["TableType"] == "EXTERNAL_TABLE", f"TableType is {table['TableType']!r}"
    assert _schema(table) == list(_ESTATE_COLUMNS), (
        f"the column list did not round-trip in order: got {_schema(table)!r}, "
        f"declared {list(_ESTATE_COLUMNS)!r}"
    )
    sd = table["StorageDescriptor"]
    declared = {"Location": location, "InputFormat": _INPUT_FORMAT,
                "OutputFormat": _OUTPUT_FORMAT, "SerdeInfo": {"SerializationLibrary": _SERDE}}
    got = {k: sd.get(k) for k in declared}
    assert got == declared, f"declared storage fields came back {got!r}, expected {declared!r}"
    defaults = {"Compressed": False, "NumberOfBuckets": 0, "SortColumns": [],
                "StoredAsSubDirectories": False}
    got_defaults = {k: sd.get(k, "<absent>") for k in defaults}
    assert got_defaults == defaults, (
        f"StorageDescriptor defaults are {got_defaults!r}, real AWS fills {defaults!r}"
    )
    table_defaults = {"Retention": 0, "VersionId": "0", "IsRegisteredWithLakeFormation": False}
    got_table_defaults = {k: table.get(k, "<absent>") for k in table_defaults}
    assert got_table_defaults == table_defaults, (
        f"table-level defaults are {got_table_defaults!r}, real AWS fills {table_defaults!r}"
    )
    invented = sorted(k for k in ("PartitionKeys", "Description", "Parameters", "Owner",
                                  "ViewOriginalText", "ViewExpandedText", "TargetTable")
                      if k in table)
    assert invented == [], (
        f"GetTable reports keys the caller never set: { {k: table[k] for k in invented} !r}"
    )
    assert "Parameters" not in sd["SerdeInfo"] and "Name" not in sd["SerdeInfo"], (
        f"the SerdeInfo gained keys it was not given: {sd['SerdeInfo']!r}"
    )
    assert table["CreateTime"] == table["UpdateTime"], (
        f"a never-updated table reports UpdateTime {table['UpdateTime']!r} != CreateTime "
        f"{table['CreateTime']!r}"
    )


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
