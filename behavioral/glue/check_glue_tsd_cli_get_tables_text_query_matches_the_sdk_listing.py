"""glue-tsd-cli-get-tables-text-query-matches-the-sdk-listing."""

from __future__ import annotations

import sys
import subprocess

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "glue-tsd-cli-get-tables-text-query-matches-the-sdk-listing"
GROUP = "cli-vs-sdk"
SERVICES = ["glue"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """`aws glue get-tables`/`get-table` with --query and --output text print the same table names
    and (name, type) column rows the SDK reads, through the CLI's own pagination and JMESPath.
    """
    require_tools("aws")
    glue = ctx.client("glue")
    db = _database(ctx, _sql_name(ctx, "sim2real_tsd_cli_"))
    loc = _location(ctx)
    _table(ctx, db, _table_input("alpha", loc))
    _table(ctx, db, _table_input("beta", loc, columns=(("k", "string"), ("v", "decimal(8,3)"))))

    def cli(*args: str) -> str:
        r = subprocess.run(["aws", "glue", *args, "--region", ctx.region, "--output", "text"],
                           env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120)
        assert r.returncode == 0, f"aws glue {args[0]} failed rc={r.returncode}: {r.stderr[-400:]!r}"
        return r.stdout

    sdk_names = [t["Name"] for t in _all_tables(glue, db)]
    assert sorted(sdk_names) == ["alpha", "beta"], f"the SDK lists {sdk_names!r}"
    cli_names = cli("get-tables", "--database-name", db, "--query", "TableList[].Name").split()
    assert cli_names == sdk_names, f"the CLI printed names {cli_names!r}, the SDK lists {sdk_names!r}"

    for name in sdk_names:
        out = cli("get-table", "--database-name", db, "--name", name,
                  "--query", "Table.StorageDescriptor.Columns[].[Name,Type]")
        rows = [tuple(line.split("\t")) for line in out.splitlines() if line]
        sdk = _schema(glue.get_table(DatabaseName=db, Name=name)["Table"])
        assert rows == sdk, f"{name}: the CLI printed rows {rows!r}, the SDK reads {sdk!r}"
        kind = cli("get-table", "--database-name", db, "--name", name, "--query", "Table.TableType")
        assert kind.strip() == "EXTERNAL_TABLE", f"{name}: the CLI printed TableType {kind!r}"


_INPUT_FORMAT = "org.apache.hadoop.mapred.TextInputFormat"
_OUTPUT_FORMAT = "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat"
_SERDE = "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe"

#: The default three-column external table schema: (name, type), in order.
_ESTATE_COLUMNS = (("id", "bigint"), ("name", "string"), ("created_date", "date"))


def _sql_name(ctx, prefix: str) -> str:
    """A Glue/Athena identifier: lowercase, underscores only."""
    return ctx.unique_name(prefix).replace("-", "_").lower()


def _location(ctx) -> str:
    """An S3 location under a unique bucket name; the catalog never dereferences it, so no bucket
    is created."""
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
