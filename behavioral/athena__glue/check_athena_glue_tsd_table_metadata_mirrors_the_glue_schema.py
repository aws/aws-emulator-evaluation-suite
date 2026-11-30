"""athena-glue-tsd-table-metadata-mirrors-the-glue-schema."""

from __future__ import annotations

import sys

from behavioral_harness import tags

CHECK = "athena-glue-tsd-table-metadata-mirrors-the-glue-schema"
GROUP = "catalog-projection"
SERVICES = ["athena", "glue"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Athena Get/ListTableMetadata project Glue's tables: columns, types, comments and partition
    keys survive, column Parameters are dropped, and the storage descriptor is folded into the
    table Parameters as location, inputformat, outputformat and serde.serialization.lib."""
    glue = ctx.client("glue")
    athena = ctx.client("athena")
    db = _database(ctx, _sql_name(ctx, "sim2real_tsd_ath_"))
    loc = _location(ctx)
    _table(ctx, db, _table_input("flat", loc))
    cols = [{"Name": "s", "Type": "struct<a:int,b:array<string>>", "Comment": "nested",
             "Parameters": {"k": "v"}},
            {"Name": "m", "Type": "map<string,int>"}]
    ti = _table_input("parted", loc, PartitionKeys=[{"Name": "dt", "Type": "string", "Comment": "day"}],
                      Parameters={"classification": "csv"})
    ti["StorageDescriptor"]["Columns"] = cols
    _table(ctx, db, ti)

    listed = []
    for page in athena.get_paginator("list_table_metadata").paginate(
            CatalogName="AwsDataCatalog", DatabaseName=db):
        listed.extend(page["TableMetadataList"])
    assert sorted(t["Name"] for t in listed) == ["flat", "parted"], (
        f"Athena lists {sorted(t['Name'] for t in listed)!r} for {db!r}, Glue holds flat and parted"
    )
    flat = next(t for t in listed if t["Name"] == "flat")
    assert [(c["Name"], c["Type"]) for c in flat["Columns"]] == list(_ESTATE_COLUMNS), (
        f"Athena reports flat's columns as {flat['Columns']!r}"
    )
    assert flat["TableType"] == "EXTERNAL_TABLE", f"Athena reports TableType {flat['TableType']!r}"
    storage = {"location": loc, "inputformat": _INPUT_FORMAT, "outputformat": _OUTPUT_FORMAT,
               "serde.serialization.lib": _SERDE}
    assert flat.get("Parameters") == storage, (
        f"Athena folds flat's storage descriptor into Parameters as {flat.get('Parameters')!r}, "
        f"expected {storage!r}"
    )
    assert "PartitionKeys" not in flat, (
        f"Athena reports partition keys {flat.get('PartitionKeys')!r} for an unpartitioned table, "
        f"whose Glue record carries no PartitionKeys key"
    )

    parted = athena.get_table_metadata(CatalogName="AwsDataCatalog", DatabaseName=db,
                                       TableName="parted")["TableMetadata"]
    want_cols = [{"Name": "s", "Type": "struct<a:int,b:array<string>>", "Comment": "nested"},
                 {"Name": "m", "Type": "map<string,int>"}]
    assert parted["Columns"] == want_cols, (
        f"Athena reports parted's columns as {parted['Columns']!r}, expected Glue's with the "
        f"per-column Parameters dropped: {want_cols!r}"
    )
    assert parted.get("PartitionKeys") == [{"Name": "dt", "Type": "string", "Comment": "day"}], (
        f"Athena reports parted's PartitionKeys as {parted.get('PartitionKeys')!r}"
    )
    assert parted.get("Parameters") == {"classification": "csv", **storage}, (
        f"Athena reports parted's Parameters as {parted.get('Parameters')!r}, expected the table "
        f"parameter plus the four storage facts"
    )
    glue_cols = glue.get_table(DatabaseName=db, Name="parted")["Table"]["StorageDescriptor"]["Columns"]
    assert glue_cols == cols, f"Glue itself still holds {glue_cols!r}, the declared {cols!r}"


_INPUT_FORMAT = "org.apache.hadoop.mapred.TextInputFormat"
_OUTPUT_FORMAT = "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat"
_SERDE = "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe"

#: The three-column external table: (name, type), in order.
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
    glue.create_database(DatabaseInput={"Name": name, **extra})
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
