"""order-by-places-nulls-last-in-both-directions."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "order-by-places-nulls-last-in-both-directions"
GROUP = "data-plane"
SERVICES = ["athena"]

_BASE = "SELECT x FROM (VALUES 2, NULL, 1) AS t(x) ORDER BY x"


def _remove_workgroup(athena, name: str):
    def undo() -> None:
        try:
            athena.delete_work_group(WorkGroup=name, RecursiveDeleteOption=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException":
                raise
    return undo


def _column(ctx, athena, wg: str, sql: str) -> list:
    """Run ``sql`` to completion and return its single column, NULL as None, header dropped."""
    qid = athena.start_query_execution(QueryString=sql, WorkGroup=wg)["QueryExecutionId"]
    assert len(qid) == 36 and qid.count("-") == 4, f"QueryExecutionId {qid!r} is not a UUID"
    left = ctx.time_left()
    deadline = time.monotonic() + max(30.0, min(200.0, (left or 200.0) - 30.0))
    while True:
        status = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]
        if status["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"{sql!r} stayed {status['State']!r} past its wait")
        time.sleep(1.0)
    assert status["State"] == "SUCCEEDED", (
        f"{sql!r} ended {status['State']!r}: {status.get('StateChangeReason')!r}"
    )
    rows = athena.get_query_results(QueryExecutionId=qid)["ResultSet"]["Rows"]
    header = [d.get("VarCharValue") for d in rows[0]["Data"]]
    assert header == ["x"], f"{sql!r} returned header {header!r}"
    return [r["Data"][0].get("VarCharValue") for r in rows[1:]]


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ORDER BY puts NULL last both ascending and descending unless NULLS FIRST is given,
    so the NULL row moves only with the explicit null ordering.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/select.html
    """
    athena = ctx.client("athena")
    wg = ctx.unique_name("sim2real-nullsort-")
    athena.create_work_group(
        Name=wg,
        Configuration={
            "EngineVersion": {"SelectedEngineVersion": "Athena engine version 3"},
            "ManagedQueryResultsConfiguration": {"Enabled": True},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_remove_workgroup(athena, wg))

    ascending = _column(ctx, athena, wg, _BASE)
    assert ascending == ["1", "2", None], f"ORDER BY x returned {ascending!r}, expected 1, 2, NULL"

    descending = _column(ctx, athena, wg, _BASE + " DESC")
    assert descending == ["2", "1", None], (
        f"ORDER BY x DESC returned {descending!r}, expected 2, 1, NULL"
    )

    nulls_first = _column(ctx, athena, wg, _BASE + " NULLS FIRST")
    assert nulls_first == [None, "1", "2"], (
        f"ORDER BY x NULLS FIRST returned {nulls_first!r}, expected NULL, 1, 2"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
