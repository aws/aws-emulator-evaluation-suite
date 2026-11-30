"""athena-table-metadata-follows-a-glue-table-drop-and-recreate."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "athena-table-metadata-follows-a-glue-table-drop-and-recreate"
GROUP = "error-propagation"
SERVICES = ["athena", "glue"]

_CATALOG = "AwsDataCatalog"
_INPUT_FORMAT = "org.apache.hadoop.mapred.TextInputFormat"
_OUTPUT_FORMAT = "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat"
_SERDE = "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe"
_FIRST = (("id", "bigint"), ("name", "string"), ("created_date", "date"))
_SECOND = (("id", "string"), ("amount", "double"))
#: Athena relays the Glue error with Glue's own per-call request id, which no caller can know.
_REQUEST_ID = re.compile(r"Request ID: [0-9a-f-]+;")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A table dropped in Glue stops resolving through Athena (MetadataException) and leaves Athena's
    listing while its sibling stays; recreated under the same name, Athena reports the new schema,
    so Athena reads the live Glue catalog rather than a copy of what it saw first."""
    athena = ctx.client("athena")
    glue = ctx.client("glue")
    db = _sql_name(ctx, "sim2real_athdrop_")
    glue.create_database(DatabaseInput={"Name": db}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    location = f"s3://{ctx.unique_name('sim2real-athdrop-loc-')}/data/"
    for name, cols in (("sample_data", _FIRST), ("keeper", _FIRST)):
        glue.create_table(DatabaseName=db, TableInput=_table_input(name, location, cols))
        ctx.on_cleanup(_teardown(lambda n=name: glue.delete_table(DatabaseName=db, Name=n),
                                 "EntityNotFoundException"))

    before = athena.get_table_metadata(CatalogName=_CATALOG, DatabaseName=db,
                                       TableName="sample_data")["TableMetadata"]
    assert _columns(before) == list(_FIRST), (
        f"the control resolves sample_data with columns {_columns(before)!r}, expected {list(_FIRST)!r}"
    )

    glue.delete_table(DatabaseName=db, Name="sample_data")
    got = _poll_error(lambda: athena.get_table_metadata(
        CatalogName=_CATALOG, DatabaseName=db, TableName="sample_data"))
    expected = ("MetadataException",
                "Entity Not Found (Service: AmazonDataCatalog; Status Code: 400; "
                "Error Code: EntityNotFoundException; Request ID: <id>; Proxy: null)")
    assert got == expected, f"GetTableMetadata after the Glue drop: expected {expected!r}, got {got!r}"
    listed = sorted(t["Name"] for t in _list_tables(athena, db))
    assert listed == ["keeper"], f"Athena lists {listed!r} after the drop, expected only ['keeper']"

    glue.create_table(DatabaseName=db, TableInput=_table_input("sample_data", location, _SECOND))
    after = _poll(lambda: _resolved(athena, db, "sample_data"), timeout_s=60.0,
                  description="the recreated table resolves through Athena")
    assert _columns(after) == list(_SECOND), (
        f"the recreated sample_data reports columns {_columns(after)!r}, expected the new schema "
        f"{list(_SECOND)!r}, not the dropped one"
    )
    listed = sorted(t["Name"] for t in _list_tables(athena, db))
    assert listed == ["keeper", "sample_data"], f"Athena lists {listed!r} after the recreate"


def _sql_name(ctx, prefix: str) -> str:
    """A Glue/Athena identifier: lowercase, underscores only."""
    return ctx.unique_name(prefix).replace("-", "_").lower()


def _table_input(name: str, location: str, columns) -> dict:
    return {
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


def _columns(table: dict) -> list[tuple[str, str]]:
    return [(c["Name"], c["Type"]) for c in table["Columns"]]


def _list_tables(athena, db: str) -> list[dict]:
    out: list[dict] = []
    for page in athena.get_paginator("list_table_metadata").paginate(
            CatalogName=_CATALOG, DatabaseName=db):
        out.extend(page["TableMetadataList"])
    return out


def _resolved(athena, db: str, table: str):
    """The table's metadata, or None while Athena still reports it missing."""
    try:
        return athena.get_table_metadata(CatalogName=_CATALOG, DatabaseName=db,
                                         TableName=table)["TableMetadata"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "MetadataException":
            return None
        raise


def _poll(probe, *, timeout_s: float, interval_s: float = 2.0, description: str):
    """probe() until it returns something truthy; raises on timeout."""
    deadline = time.monotonic() + timeout_s
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{description}: not met within {timeout_s}s")
        time.sleep(interval_s)


def _poll_error(fn, timeout_s: float = 60.0):
    """(code, message) once fn() is refused, the Glue request id normalised; bounded, because the
    drop may reach Athena's catalog read late. Raises if fn() keeps succeeding."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
        except ClientError as exc:
            err = exc.response["Error"]
            return err["Code"], _REQUEST_ID.sub("Request ID: <id>;", err.get("Message", ""))
        if time.monotonic() > deadline:
            raise AssertionError(f"the call still succeeds {timeout_s}s after the Glue drop")
        time.sleep(2.0)


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found means gone."""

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
