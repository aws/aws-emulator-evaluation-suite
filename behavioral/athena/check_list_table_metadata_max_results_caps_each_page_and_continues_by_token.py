"""list-table-metadata-max-results-caps-each-page-and-continues-by-token."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "list-table-metadata-max-results-caps-each-page-and-continues-by-token"
GROUP = "metadata-paging"
SERVICES = ["athena"]

_CATALOG = "AwsDataCatalog"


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


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListTableMetadata returns at most MaxResults tables per page with a NextToken while more
    remain, and following the tokens yields every table of the database exactly once.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/datastores-hive-cli.html
    Reference: https://docs.aws.amazon.com/athena/latest/APIReference/API_ListTableMetadata.html
    """
    athena = ctx.client("athena")
    workgroup = ctx.unique_name("sim2real-ltm-pages-")
    database = ctx.unique_name("sim2real_ltm_pages_")
    views = sorted(f"{database}_v{n}" for n in range(3))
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
    for n, view in enumerate(views):
        state = _sql(athena, workgroup, f"CREATE VIEW {database}.{view} AS SELECT {n} AS n", budget)
        assert state == "SUCCEEDED", f"CREATE VIEW {view!r} ended {state!r}"

    # The views are visible once their DDL succeeded; poll only in case the listing converges later.
    deadline = time.monotonic() + budget
    while True:
        pages = []
        kwargs = {"CatalogName": _CATALOG, "DatabaseName": database, "MaxResults": 2}
        while True:
            page = athena.list_table_metadata(**kwargs)
            pages.append(page)
            if "NextToken" not in page:
                break
            kwargs["NextToken"] = page["NextToken"]
        listed = [t["Name"] for p in pages for t in p["TableMetadataList"]]
        if sorted(listed) == views or time.monotonic() > deadline:
            break
        time.sleep(2)

    assert sorted(listed) == views, (
        f"the token chain listed {sorted(listed)!r}, expected exactly {views!r}"
    )
    assert len(listed) == len(set(listed)), f"a table was listed twice: {listed!r}"
    sizes = [len(p["TableMetadataList"]) for p in pages]
    assert all(size <= 2 for size in sizes), f"a page exceeded MaxResults=2: sizes {sizes!r}"
    assert sizes[0] == 2, f"the first page held {sizes[0]} tables, expected 2 of 3"
    assert "NextToken" in pages[0], "the first page of 2 out of 3 tables carried no NextToken"
    types = {t["Name"]: t["TableType"] for p in pages for t in p["TableMetadataList"]}
    assert set(types.values()) == {"VIRTUAL_VIEW"}, f"table types were {types!r}"

    whole = athena.list_table_metadata(
        CatalogName=_CATALOG, DatabaseName=database, MaxResults=50
    )
    whole_names = sorted(t["Name"] for t in whole["TableMetadataList"])
    assert whole_names == views, (
        f"one page of MaxResults=50 listed {whole_names!r}, expected {views!r}"
    )
    assert "NextToken" not in whole, "a page holding every table still carried a NextToken"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
