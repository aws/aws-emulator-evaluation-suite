"""glue-batch-delete-table-in-a-missing-database-rejected-and-deletes-nothing."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "glue-batch-delete-table-in-a-missing-database-rejected-and-deletes-nothing"
GROUP = "catalog-rejections"
SERVICES = ["glue"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """BatchDeleteTable naming a database that does not exist fails the whole call with
    EntityNotFoundException, not per entry, and leaves same-named tables in a real database intact.
    """
    glue = ctx.client("glue")
    db = _database(ctx, _sql_name(ctx, "sim2real_bdt_db_"))
    loc = f"s3://{ctx.unique_name('sim2real-bdt-').lower()}/logs/"
    names = [_table(ctx, db, _table_input(f"logs_{i}", loc)) for i in range(2)]
    missing = _sql_name(ctx, "sim2real_bdt_nodb_")

    got = _error(lambda: glue.batch_delete_table(DatabaseName=missing, TablesToDelete=names))
    assert got == ("EntityNotFoundException", f"Database {missing} not found."), (
        f"BatchDeleteTable in a missing database returned {got!r}"
    )
    left = sorted(t["Name"] for t in glue.get_tables(DatabaseName=db)["TableList"])
    assert left == sorted(names), (
        f"the refused batch removed tables from {db!r}: it now lists {left!r}, expected {sorted(names)!r}"
    )
    got = _error(lambda: glue.get_database(Name=missing))
    assert got == ("EntityNotFoundException", f"Database {missing} not found."), (
        f"the refused batch left database {missing!r} behind: get_database returned {got!r}"
    )

    # The identical batch through the database that holds the tables deletes them.
    resp = glue.batch_delete_table(DatabaseName=db, TablesToDelete=names)
    assert resp.get("Errors") == [], f"BatchDeleteTable in {db!r} reported {resp.get('Errors')!r}"
    after = glue.get_tables(DatabaseName=db)["TableList"]
    assert after == [], f"after the batch {db!r} still lists {[t['Name'] for t in after]!r}"
    got = _error(lambda: glue.get_table(DatabaseName=db, Name=names[0]))
    assert got == ("EntityNotFoundException", "Entity Not Found"), (
        f"GetTable on the deleted table {names[0]!r} returned {got!r}"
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
