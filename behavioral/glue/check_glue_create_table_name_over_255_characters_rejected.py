"""glue-create-table-name-over-255-characters-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "glue-create-table-name-over-255-characters-rejected"
GROUP = "catalog-rejections"
SERVICES = ["glue"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateTable with a 256-character table name is ValidationException and creates nothing, while
    a 255-character name, the limit, is stored and resolves through GetTable.
    """
    glue = ctx.client("glue")
    db = _database(ctx, _sql_name(ctx, "sim2real_ctn_"))
    loc = f"s3://{ctx.unique_name('sim2real-ctn-').lower()}/logs/"

    at_limit = "t" * 255
    _table(ctx, db, _table_input(at_limit, loc))
    stored = glue.get_table(DatabaseName=db, Name=at_limit)["Table"]["Name"]
    assert stored == at_limit, f"the 255-character table came back named with {len(stored)} characters"

    past = "t" * 256
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=db, Name=past),
                             "EntityNotFoundException", "ValidationException"))
    got = _error(lambda: glue.create_table(DatabaseName=db, TableInput=_table_input(past, loc)))
    assert got == ("ValidationException",
                   f"1 validation error detected: Value '{past}' at 'table.name' failed to "
                   "satisfy constraint: Member must have length less than or equal to 255"), (
        f"CreateTable with a 256-character name returned {got!r}"
    )
    listed = [t["Name"] for t in glue.get_tables(DatabaseName=db)["TableList"]]
    assert listed == [at_limit], (
        f"after the refused create {db!r} lists names of lengths {[len(n) for n in listed]!r}"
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
