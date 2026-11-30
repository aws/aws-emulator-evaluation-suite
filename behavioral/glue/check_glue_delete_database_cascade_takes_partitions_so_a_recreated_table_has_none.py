"""glue-delete-database-cascade-takes-partitions-so-a-recreated-table-has-none."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "glue-delete-database-cascade-takes-partitions-so-a-recreated-table-has-none"
GROUP = "catalog-cascade"
SERVICES = ["glue"]

_KEYS = [{"Name": "day", "Type": "string"}]
_DAY = "2026-01-02"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteDatabase cascades through a partitioned table's partitions: re-creating the database and
    the identical table yields a table with no partitions, and the old partition is not found.
    """
    glue = ctx.client("glue")
    db = _database(ctx, _sql_name(ctx, "sim2real_casc_part_"))
    loc = f"s3://{ctx.unique_name('sim2real-casc-').lower()}/logs/"
    table_input = _table_input("access_logs", loc, PartitionKeys=_KEYS)
    tbl = _table(ctx, db, table_input)
    glue.create_partition(DatabaseName=db, TableName=tbl, PartitionInput={
        "Values": [_DAY],
        "StorageDescriptor": {**table_input["StorageDescriptor"], "Location": f"{loc}day={_DAY}/"}})
    before = glue.get_partition(DatabaseName=db, TableName=tbl, PartitionValues=[_DAY])["Partition"]
    assert before["Values"] == [_DAY], f"the control partition reads back as {before['Values']!r}"

    glue.delete_database(Name=db)
    got = _error(lambda: glue.get_database(Name=db))
    assert got == ("EntityNotFoundException", f"Database {db} not found."), (
        f"GetDatabase after DeleteDatabase returned {got!r}"
    )

    glue.create_database(DatabaseInput={"Name": db}, Tags={"sim2real": CHECK})
    glue.create_table(DatabaseName=db, TableInput=table_input)
    parts = glue.get_partitions(DatabaseName=db, TableName=tbl)["Partitions"]
    assert parts == [], (
        f"the re-created table inherited partitions {[p['Values'] for p in parts]!r} from the deleted one"
    )
    got = _error(lambda: glue.get_partition(DatabaseName=db, TableName=tbl, PartitionValues=[_DAY]))
    assert got == ("EntityNotFoundException", "Cannot find partition."), (
        f"GetPartition for the deleted table's partition returned {got!r}"
    )


def _sql_name(ctx, prefix: str) -> str:
    """A Glue identifier: lowercase, underscores only."""
    return ctx.unique_name(prefix).replace("-", "_").lower()


def _table_input(name: str, location: str, *, description: str = "access logs", **extra) -> dict:
    """A small external table over `location`."""
    return {
        "Name": name,
        "Description": description,
        "TableType": "EXTERNAL_TABLE",
        "Parameters": {"EXTERNAL": "TRUE"},
        "StorageDescriptor": {
            "Columns": [{"Name": "request_id", "Type": "string"}, {"Name": "status", "Type": "int"}],
            "Location": location,
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                          "Parameters": {"field.delim": "\t"}},
        },
        **extra,
    }


def _database(ctx, name: str) -> str:
    glue = ctx.client("glue")
    glue.create_database(DatabaseInput={"Name": name}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=name), "EntityNotFoundException"))
    return name


def _table(ctx, database: str, table_input: dict) -> str:
    glue = ctx.client("glue")
    name = table_input["Name"].lower()
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=database, Name=name),
                             "EntityNotFoundException"))
    glue.create_table(DatabaseName=database, TableInput=table_input)
    return name


def _error(fn) -> tuple[str, str]:
    """(code, message) of the refusal fn() raises; an unexpected success raises."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError("the call SUCCEEDED; real AWS refuses it")


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
