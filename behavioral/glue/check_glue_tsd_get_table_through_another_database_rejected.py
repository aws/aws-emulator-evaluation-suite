"""glue-tsd-get-table-through-another-database-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "glue-tsd-get-table-through-another-database-rejected"
GROUP = "scoping-boundary"
SERVICES = ["glue"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetTable for a table that exists only in database A is rejected with EntityNotFoundException
    when asked through database B: a table's identity is the PAIR (database, name), not name alone.
    """
    glue = ctx.client("glue")
    a = _database(ctx, _sql_name(ctx, "sim2real_tsd_sca_"))
    b = _database(ctx, _sql_name(ctx, "sim2real_tsd_scb_"))
    name = _table(ctx, a, _table_input("only_in_a", _location(ctx)))

    found = glue.get_table(DatabaseName=a, Name=name)["Table"]
    assert (found["DatabaseName"], found["Name"]) == (a, name), (
        f"the control GetTable returned {(found['DatabaseName'], found['Name'])!r}"
    )
    got = _error(lambda: glue.get_table(DatabaseName=b, Name=name))
    expected = ("EntityNotFoundException", "Entity Not Found")
    assert got == expected, (
        f"GetTable({b!r}, {name!r}) returned {got!r} for a table that exists only in {a!r}; "
        f"expected {expected!r}"
    )
    assert _all_tables(glue, b) == [], f"database {b!r} lists {_all_tables(glue, b)!r}"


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
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=name), "EntityNotFoundException"))
    return name


def _table(ctx, db: str, table_input: dict) -> str:
    """Create a table and register its delete immediately."""
    glue = ctx.client("glue")
    glue.create_table(DatabaseName=db, TableInput=table_input)
    name = table_input["Name"]
    ctx.on_cleanup(
        _teardown(lambda: glue.delete_table(DatabaseName=db, Name=name), "EntityNotFoundException")
    )
    return name


def _teardown(undo, *not_found: str):
    """``undo()``, where only the resource's own not-found code means it is already gone."""
    from botocore.exceptions import ClientError

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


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
