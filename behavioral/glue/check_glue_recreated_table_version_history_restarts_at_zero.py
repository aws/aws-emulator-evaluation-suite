"""glue-recreated-table-version-history-restarts-at-zero."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "glue-recreated-table-version-history-restarts-at-zero"
GROUP = "catalog-versions"
SERVICES = ["glue"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteTable drops the table's version history: a table re-created under the same name starts at
    VersionId 0 with one version, and the deleted table's version 1 is not found.
    """
    glue = ctx.client("glue")
    db = _database(ctx, _sql_name(ctx, "sim2real_ver_reset_"))
    loc = f"s3://{ctx.unique_name('sim2real-ver-').lower()}/logs/"
    tbl = _table(ctx, db, _table_input("access_logs", loc, description="first"))
    glue.update_table(DatabaseName=db, TableInput=_table_input(tbl, loc, description="first, updated"))
    history = sorted(v["VersionId"] for v in _versions(glue, db, tbl))
    assert history == ["0", "1"], f"after one update the history holds {history!r}"

    glue.delete_table(DatabaseName=db, Name=tbl)
    got = _error(lambda: glue.get_table(DatabaseName=db, Name=tbl))
    assert got == ("EntityNotFoundException", "Entity Not Found"), f"GetTable after delete returned {got!r}"

    glue.create_table(DatabaseName=db, TableInput=_table_input(tbl, loc, description="second"))
    current = glue.get_table(DatabaseName=db, Name=tbl)["Table"]
    assert (current["VersionId"], current.get("Description")) == ("0", "second"), (
        f"the re-created table is at {(current['VersionId'], current.get('Description'))!r}"
    )
    history = [(v["VersionId"], v["Table"].get("Description")) for v in _versions(glue, db, tbl)]
    assert history == [("0", "second")], f"the re-created table's history is {history!r}"
    got = _error(lambda: glue.get_table_version(DatabaseName=db, TableName=tbl, VersionId="1"))
    assert got == ("EntityNotFoundException", "Version not found."), (
        f"GetTableVersion 1 of the deleted table returned {got!r}"
    )


def _versions(glue, db: str, tbl: str) -> list[dict]:
    out: list[dict] = []
    for page in glue.get_paginator("get_table_versions").paginate(DatabaseName=db, TableName=tbl):
        out += page["TableVersions"]
    return out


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
