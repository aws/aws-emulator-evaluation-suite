"""start-query-execution-engine-version-auto-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-query-execution-engine-version-auto-rejected"
GROUP = "engine-version"
SERVICES = ["athena"]

_TERMINAL = ("SUCCEEDED", "FAILED", "CANCELLED")
_QID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal; an unexpected success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the request to be refused, but it was accepted: {result!r}")


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return time.monotonic() + max(5.0, min(cap, left - 60.0))


def _finish(ctx, athena, qid: str) -> dict:
    deadline = _deadline(ctx, 180.0)
    while True:
        execution = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
        if execution["Status"]["State"] in _TERMINAL:
            return execution
        if time.monotonic() > deadline:
            raise AssertionError(f"query stayed {execution['Status']['State']!r} past its deadline")
        time.sleep(1)


def _listed(athena, workgroup: str) -> set:
    pages = athena.get_paginator("list_query_executions").paginate(WorkGroup=workgroup)
    return {qid for page in pages for qid in page["QueryExecutionIds"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartQueryExecution refuses EngineVersion AUTO, which only a workgroup may select, while a
    named engine version from ListEngineVersions runs the same query.
    """
    athena = ctx.client("athena")
    workgroup = ctx.unique_name("sim2real-sqe-auto-")
    athena.create_work_group(
        Name=workgroup,
        Configuration={"ManagedQueryResultsConfiguration": {"Enabled": True}},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        lambda w=workgroup: athena.delete_work_group(WorkGroup=w, RecursiveDeleteOption=True)
    )

    offered, token = set(), None
    while True:
        page = athena.list_engine_versions(**({"NextToken": token} if token else {}))
        offered |= {v["SelectedEngineVersion"] for v in page["EngineVersions"]}
        token = page.get("NextToken")
        if not token:
            break
    named = "Athena engine version 3"
    assert named in offered, f"ListEngineVersions does not offer {named!r}: {sorted(offered)!r}"

    sql = "SELECT 'engine-pinned' AS marker"
    qid = athena.start_query_execution(QueryString=sql, WorkGroup=workgroup, EngineVersion=named)[
        "QueryExecutionId"
    ]
    assert _QID.fullmatch(qid), f"StartQueryExecution returned QueryExecutionId {qid!r}"
    control = _finish(ctx, athena, qid)
    assert control["Status"]["State"] == "SUCCEEDED", (
        f"the query pinned to {named!r} ended {control['Status']!r}"
    )
    rows = athena.get_query_results(QueryExecutionId=qid)["ResultSet"]["Rows"]
    values = [[cell.get("VarCharValue") for cell in row["Data"]] for row in rows]
    assert values == [["marker"], ["engine-pinned"]], f"the pinned query returned {values!r}"

    got = _refusal(lambda: athena.start_query_execution(
        QueryString=sql, WorkGroup=workgroup, EngineVersion="AUTO"
    ))
    assert got == ("InvalidRequestException", "The selected engine version is not valid."), (
        f"EngineVersion AUTO on StartQueryExecution returned {got!r}"
    )

    deadline = _deadline(ctx, 60.0)
    seen = _listed(athena, workgroup)
    while qid not in seen:
        if time.monotonic() > deadline:
            raise AssertionError(f"the control query never listed; the workgroup lists {seen!r}")
        time.sleep(1)
        seen = _listed(athena, workgroup)
    assert seen == {qid}, (
        f"the workgroup lists {len(seen)} executions; only the control query should exist"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
