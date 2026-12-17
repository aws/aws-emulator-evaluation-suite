"""like-pattern-match-is-case-sensitive."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "like-pattern-match-is-case-sensitive"
GROUP = "data-plane"
SERVICES = ["athena"]

_SQL = "SELECT 'abc' LIKE 'A%' AS a, 'abc' LIKE 'a%' AS b, 'ABC' LIKE 'a_c' AS c"


def _drop_workgroup(athena, name: str):
    def undo() -> None:
        try:
            athena.delete_work_group(WorkGroup=name, RecursiveDeleteOption=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException":
                raise
    return undo


def _finish(ctx, athena, qid: str) -> dict:
    """Poll the execution until it leaves QUEUED/RUNNING, bounded by the check's budget."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(30.0, min(240.0, (left or 240.0) - 30.0))
    while True:
        qe = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
        if qe["Status"]["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            return qe
        if time.monotonic() > deadline:
            raise AssertionError(f"query stayed {qe['Status']['State']!r} past its wait")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """LIKE compares case-sensitively: 'abc' LIKE 'A%' and 'ABC' LIKE 'a_c' are false while
    'abc' LIKE 'a%' is true, typed boolean in the result set metadata.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/select.html
    """
    athena = ctx.client("athena")
    wg = ctx.unique_name("sim2real-like-")
    athena.create_work_group(
        Name=wg,
        Configuration={
            "EngineVersion": {"SelectedEngineVersion": "Athena engine version 3"},
            "ManagedQueryResultsConfiguration": {"Enabled": True},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_drop_workgroup(athena, wg))

    qid = athena.start_query_execution(QueryString=_SQL, WorkGroup=wg)["QueryExecutionId"]
    assert isinstance(qid, str) and len(qid) == 36 and qid.count("-") == 4, (
        f"QueryExecutionId {qid!r} is not a UUID"
    )
    qe = _finish(ctx, athena, qid)
    assert qe["Status"]["State"] == "SUCCEEDED", (
        f"the LIKE query ended {qe['Status']['State']!r}: {qe['Status'].get('StateChangeReason')!r}"
    )
    assert qe["Query"] == _SQL, f"the execution reports query text {qe['Query']!r}"

    rs = athena.get_query_results(QueryExecutionId=qid)["ResultSet"]
    cols = [(c["Name"], c["Type"]) for c in rs["ResultSetMetadata"]["ColumnInfo"]]
    assert cols == [("a", "boolean"), ("b", "boolean"), ("c", "boolean")], (
        f"result columns were {cols!r}, expected a, b, c typed boolean"
    )
    rows = [[d.get("VarCharValue") for d in r["Data"]] for r in rs["Rows"]]
    assert rows == [["a", "b", "c"], ["false", "true", "false"]], (
        f"result rows were {rows!r}; expected the header then false, true, false"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
