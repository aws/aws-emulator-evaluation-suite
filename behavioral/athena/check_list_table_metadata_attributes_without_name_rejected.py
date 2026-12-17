"""list-table-metadata-attributes-without-name-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-table-metadata-attributes-without-name-rejected"
GROUP = "metadata-projection"
SERVICES = ["athena"]

_CATALOG = "AwsDataCatalog"
# Table attributes a projection to NAME leaves out.
_OMITTED_BY_NAME = {"TableType", "Columns", "PartitionKeys", "CreateTime", "LastAccessTime"}


def _sql(athena, workgroup: str, statement: str, budget_s: float) -> str:
    """Run one statement in ``workgroup`` to a terminal state and return that state."""
    qid = athena.start_query_execution(QueryString=statement, WorkGroup=workgroup)[
        "QueryExecutionId"
    ]
    deadline = time.monotonic() + budget_s
    while True:
        status = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]
        if status["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            return status["State"]
        if time.monotonic() > deadline:
            raise AssertionError(f"{statement!r} still {status['State']!r} after {budget_s}s")
        time.sleep(1)


def _drop_database(athena, workgroup: str, database: str) -> None:
    state = _sql(athena, workgroup, f"DROP DATABASE IF EXISTS {database} CASCADE", 120)
    if state != "SUCCEEDED":
        raise AssertionError(f"dropping database {database!r} ended {state!r}")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with, the relayed catalog request id masked.

    An unexpected success raises.
    """
    try:
        result = fn()
    except ClientError as exc:
        message = re.sub(
            r"Request ID: [0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12};",
            "Request ID: <request-id>;",
            exc.response["Error"]["Message"],
        )
        return exc.response["Error"]["Code"], message
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _listing(athena, database: str, attributes: list[str] | None) -> list[dict]:
    kwargs = {"CatalogName": _CATALOG, "DatabaseName": database}
    if attributes is not None:
        kwargs["AttributesToGet"] = attributes
    tables: list[dict] = []
    while True:
        page = athena.list_table_metadata(**kwargs)
        tables.extend(page["TableMetadataList"])
        if "NextToken" not in page:
            return tables
        kwargs["NextToken"] = page["NextToken"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ListTableMetadata projects a table to NAME, or NAME and TABLE_TYPE, through AttributesToGet,
    and refuses a projection that leaves NAME out.

    Reference: https://docs.aws.amazon.com/athena/latest/APIReference/API_ListTableMetadata.html
    """
    athena = ctx.client("athena")
    workgroup = ctx.unique_name("sim2real-ltm-attrs-")
    database = ctx.unique_name("sim2real_ltm_attrs_")
    view = f"{database}_view"
    budget = max(60.0, min(180.0, (ctx.time_left() or 900.0) / 6))

    athena.create_work_group(
        Name=workgroup,
        Configuration={
            "ManagedQueryResultsConfiguration": {"Enabled": True},
            "EnforceWorkGroupConfiguration": True,
            "EngineVersion": {"SelectedEngineVersion": "Athena engine version 3"},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        lambda: athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True)
    )
    state = _sql(athena, workgroup, f"CREATE DATABASE {database}", budget)
    ctx.on_cleanup(lambda: _drop_database(athena, workgroup, database))
    assert state == "SUCCEEDED", f"CREATE DATABASE ended {state!r}"
    state = _sql(
        athena, workgroup, f"CREATE VIEW {database}.{view} AS SELECT 'a' AS letter", budget
    )
    assert state == "SUCCEEDED", f"CREATE VIEW ended {state!r}"

    full = _listing(athena, database, None)
    assert [t["Name"] for t in full] == [view], f"the full listing named {full!r}"
    assert [c["Name"] for c in full[0]["Columns"]] == ["letter"], (
        f"the full listing carried columns {full[0].get('Columns')!r}"
    )

    names_only = _listing(athena, database, ["NAME"])
    assert [t["Name"] for t in names_only] == [view], f"[NAME] listed {names_only!r}"
    leaked = _OMITTED_BY_NAME & set(names_only[0])
    assert not leaked, f"AttributesToGet=[NAME] still returned {sorted(leaked)!r}: {names_only!r}"

    typed = _listing(athena, database, ["NAME", "TABLE_TYPE"])
    assert [(t["Name"], t.get("TableType")) for t in typed] == [(view, "VIRTUAL_VIEW")], (
        f"AttributesToGet=[NAME, TABLE_TYPE] returned {typed!r}"
    )
    leaked = (_OMITTED_BY_NAME - {"TableType"}) & set(typed[0])
    assert not leaked, f"[NAME, TABLE_TYPE] still returned {sorted(leaked)!r}: {typed!r}"

    got = _refusal(
        lambda: athena.list_table_metadata(
            CatalogName=_CATALOG, DatabaseName=database, AttributesToGet=["TABLE_TYPE"]
        )
    )
    expected = (
        "MetadataException",
        "AttributesToGet must contain NAME. (Service: AmazonDataCatalog; Status Code: 400; "
        "Error Code: InvalidInputException; Request ID: <request-id>; Proxy: null)",
    )
    assert got == expected, (
        f"AttributesToGet=[TABLE_TYPE] was refused with {got!r}"
    )

    again = _listing(athena, database, ["NAME", "TABLE_TYPE"])
    assert again == typed, f"after the refusal the projection returned {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
