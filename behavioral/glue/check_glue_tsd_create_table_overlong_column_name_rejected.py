"""glue-tsd-create-table-overlong-column-name-rejected."""

from __future__ import annotations

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "glue-tsd-create-table-overlong-column-name-rejected"
GROUP = "constraint-boundary"
SERVICES = ["glue"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateTable with a 256-character column name is rejected with ValidationException and
    leaves no table behind, while a 255-character name - the limit - is stored verbatim.
    """
    glue = ctx.client("glue")
    db = _database(ctx, _sql_name(ctx, "sim2real_tsd_cn_"))
    loc = _location(ctx)
    at_limit = "c" * 255
    name = _table(ctx, db, _table_input("at_limit", loc, columns=((at_limit, "string"),)))
    stored = _schema(glue.get_table(DatabaseName=db, Name=name)["Table"])
    assert stored == [(at_limit, "string")], (
        f"the 255-character column came back as {[(len(n), t) for n, t in stored]!r}"
    )

    past_limit = "c" * 256
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=db, Name="past_limit"),
                             "EntityNotFoundException"))
    got = _error(lambda: glue.create_table(
        DatabaseName=db, TableInput=_table_input("past_limit", loc, columns=((past_limit, "string"),))))
    assert got == ("ValidationException",
                   f"1 validation error detected: Value '{past_limit}' at "
                   "'table.storageDescriptor.columns.1.member.name' failed to satisfy "
                   "constraint: Member must have length less than or equal to 255"), (
        f"CreateTable with a 256-character column name returned {got!r}"
    )
    after = sorted(t["Name"] for t in _all_tables(glue, db))
    assert after == ["at_limit"], f"after the rejected create the database lists {after!r}"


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
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=name), "EntityNotFoundException"))
    return name


def _table(ctx, db: str, table_input: dict) -> str:
    """Create a table and register its delete immediately."""
    glue = ctx.client("glue")
    glue.create_table(DatabaseName=db, TableInput=table_input)
    name = table_input["Name"]
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=db, Name=name),
                             "EntityNotFoundException"))
    return name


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


def _error(fn) -> tuple[str, str]:
    """(code, message) of the refusal fn() raises; an unexpected success raises."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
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
