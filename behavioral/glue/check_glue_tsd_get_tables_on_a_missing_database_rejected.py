"""glue-tsd-get-tables-on-a-missing-database-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "glue-tsd-get-tables-on-a-missing-database-rejected"
GROUP = "reference-boundary"
SERVICES = ["glue"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetTables naming a database that does not exist is rejected with EntityNotFoundException -
    not answered with an empty TableList - while the existing database beside it lists its table.
    """
    glue = ctx.client("glue")
    db = _database(ctx, _sql_name(ctx, "sim2real_tsd_nodb_"))
    _table(ctx, db, _table_input("sample_data", _location(ctx)))

    control = [t["Name"] for t in _all_tables(glue, db)]
    assert control == ["sample_data"], f"the control database lists {control!r}"

    missing = db + "_absent"
    code, message = _error_code(lambda: glue.get_tables(DatabaseName=missing))
    expected = f"Database {missing} not found."
    assert (code, message) == ("EntityNotFoundException", expected), (
        f"GetTables on the missing database {missing!r} returned {(code, message)!r}, expected "
        f"{('EntityNotFoundException', expected)!r}"
    )
    code, message = _error_code(lambda: glue.get_database(Name=missing))
    assert (code, message) == ("EntityNotFoundException", expected), (
        f"GetDatabase on {missing!r} returned {(code, message)!r}; the rejected GetTables must "
        f"not have created it"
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
    glue.create_database(DatabaseInput={"Name": name, **extra})
    ctx.on_cleanup(lambda: _drop_database(ctx, name))
    return name


def _drop_database(ctx, name: str) -> None:
    from botocore.exceptions import ClientError

    try:
        ctx.client("glue").delete_database(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFoundException":
            raise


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
            raise


def _error_code(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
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
