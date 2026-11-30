"""glue-tsd-get-table-for-a-missing-table-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "glue-tsd-get-table-for-a-missing-table-rejected"
GROUP = "reference-boundary"
SERVICES = ["glue"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetTable naming a table the database does not hold is rejected with
    EntityNotFoundException and the exact message - neither an empty Table nor another table - and
    the rejection leaves the database's listing unchanged.
    """
    glue = ctx.client("glue")
    db = _database(ctx, _sql_name(ctx, "sim2real_tsd_notbl_"))
    name = _table(ctx, db, _table_input("sample_data", _location(ctx)))

    control = glue.get_table(DatabaseName=db, Name=name)["Table"]
    assert _schema(control) == list(_ESTATE_COLUMNS), f"the control reads {_schema(control)!r}"

    code, message = _error(lambda: glue.get_table(DatabaseName=db, Name=name + "_absent"))
    assert code == "EntityNotFoundException", (
        f"GetTable for the missing table {name + '_absent'!r} returned {code!r}, expected "
        f"EntityNotFoundException"
    )
    assert message == "Entity Not Found", (
        f"GetTable for the missing table {name + '_absent'!r} returned message {message!r}, "
        f"expected 'Entity Not Found'"
    )
    after = [t["Name"] for t in _all_tables(glue, db)]
    assert after == [name], f"after the rejected GetTable the database lists {after!r}"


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


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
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
