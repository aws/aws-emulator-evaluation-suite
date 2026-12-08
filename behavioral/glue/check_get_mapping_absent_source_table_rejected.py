"""get-mapping-absent-source-table-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'get-mapping-absent-source-table-rejected'
GROUP = 'catalog'
SERVICES = ['glue']

_NOT_FOUND = (
    "Entity Not Found (Service: AmazonDataCatalog; Status Code: 400; "
    "Error Code: EntityNotFoundException; Request ID: {request_id}; Proxy: null)"
)
_REQUEST_ID = re.compile(r"Request ID: [0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12};")


def _refusal(fn) -> tuple[int, str, str]:
    """HTTP status, code and request-id-masked message of the refusal ``fn`` raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        masked = _REQUEST_ID.sub("Request ID: {request_id};", err.get("Message", ""))
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], masked
    raise AssertionError(f"expected GetMapping to be refused, but it answered {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetMapping maps each column of a source table onto a live sink table, and refuses a source
    that was never created, or one deleted while the sink stays, with EntityNotFoundException.
    """
    glue = ctx.client("glue")
    db = ctx.unique_name("sim2real-behav-mapsrc-db-").replace("-", "_")
    table = ctx.unique_name("sim2real-behav-mapsrc-t-").replace("-", "_")
    sink = ctx.unique_name("sim2real-behav-mapsrc-sink-").replace("-", "_")
    absent = ctx.unique_name("sim2real-behav-mapsrc-none-").replace("-", "_")

    glue.create_database(DatabaseInput={"Name": db})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    columns = [{"Name": "sku", "Type": "string"}, {"Name": "qty", "Type": "bigint"}]
    for name in (table, sink):
        glue.create_table(
            DatabaseName=db,
            TableInput={
                "Name": name,
                "TableType": "EXTERNAL_TABLE",
                "StorageDescriptor": {
                    "Columns": columns,
                    "Location": f"s3://{name.replace('_', '-')}/items/",
                },
            },
        )
        ctx.on_cleanup(_teardown(
            lambda name=name: glue.delete_table(DatabaseName=db, Name=name),
            "EntityNotFoundException",
        ))

    own = {"DatabaseName": db, "TableName": table}
    kept = {"DatabaseName": db, "TableName": sink}
    mapping = glue.get_mapping(Source=own, Sinks=[kept])["Mapping"]
    pairs = {(m["SourcePath"], m["SourceType"], m["TargetPath"], m["TargetType"]) for m in mapping}
    assert pairs == {("sku", "string", "sku", "string"), ("qty", "long", "qty", "long")}, (
        f"GetMapping of the table onto its twin gave {sorted(pairs)!r}"
    )
    assert {m["SourceTable"] for m in mapping} == {table}, (
        f"mapping entries name source tables {sorted({m['SourceTable'] for m in mapping})!r}"
    )

    never = _refusal(lambda: glue.get_mapping(
        Source={"DatabaseName": db, "TableName": absent}, Sinks=[kept]
    ))
    assert never == (400, "EntityNotFoundException", _NOT_FOUND), (
        f"GetMapping from a table never created answered {never!r}"
    )

    glue.delete_table(DatabaseName=db, Name=table)
    gone = _refusal(lambda: glue.get_mapping(Source=own, Sinks=[kept]))
    assert gone == (400, "EntityNotFoundException", _NOT_FOUND), (
        f"GetMapping from the deleted table onto a live sink answered {gone!r}"
    )
    names = [t["Name"] for t in glue.get_tables(DatabaseName=db)["TableList"]]
    assert names == [sink], f"after deleting only the source the database lists {len(names)} tables"
    still = glue.get_mapping(Source=kept, Sinks=[kept])["Mapping"]
    assert {m["SourceTable"] for m in still} == {sink} and len(still) == 2, (
        f"GetMapping of the live sink after the source delete gave {len(still)} entries"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
