"""glue-tsd-fresh-table-has-exactly-one-version-matching-get-table."""

from __future__ import annotations

import sys

from behavioral_harness import tags

CHECK = "glue-tsd-fresh-table-has-exactly-one-version-matching-get-table"
GROUP = "catalog-versions"
SERVICES = ["glue"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A never-updated table's GetTableVersions history holds exactly one version, VersionId "0",
    whose Table is the record GetTable returns.
    """
    glue = ctx.client("glue")
    db = _database(ctx, _sql_name(ctx, "sim2real_tsd_ver_"))
    name = _table(ctx, db, _table_input("sample_data", _location(ctx)))

    live = glue.get_table(DatabaseName=db, Name=name)["Table"]
    versions = glue.get_table_versions(DatabaseName=db, TableName=name)["TableVersions"]
    assert len(versions) == 1, (
        f"a never-updated table has {len(versions)} versions: {[v.get('VersionId') for v in versions]!r}"
    )
    assert versions[0]["VersionId"] == "0" == live["VersionId"], (
        f"history VersionId {versions[0]['VersionId']!r}, live VersionId {live['VersionId']!r}; "
        f"both must be '0'"
    )
    snap = versions[0]["Table"]
    diff = sorted(k for k in set(snap) | set(live) if snap.get(k) != live.get(k))
    assert diff == [], (
        f"the version snapshot and the live table disagree on {diff!r}: "
        f"snapshot={ {k: snap.get(k) for k in diff} !r} live={ {k: live.get(k) for k in diff} !r}"
    )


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
