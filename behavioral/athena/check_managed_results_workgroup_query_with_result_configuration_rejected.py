"""managed-results-workgroup-query-with-result-configuration-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "managed-results-workgroup-query-with-result-configuration-rejected"
GROUP = "validation"
SERVICES = ["athena"]

_ENDED = ("SUCCEEDED", "FAILED", "CANCELLED")
_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_SQL = "SELECT 7 AS seven"


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was accepted, returning {out!r}")


def _finished(ctx, athena, qid: str) -> dict:
    left = ctx.time_left()
    cap = 180.0 if left is None else max(20.0, min(180.0, left - 60.0))
    end = time.monotonic() + cap
    while True:
        qe = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
        if qe["Status"]["State"] in _ENDED:
            return qe
        if time.monotonic() > end:
            raise AssertionError(f"execution held {qe['Status']['State']!r} for {cap:.0f}s")
        time.sleep(1.0)


def _executions(athena, wg: str) -> set:
    ids = set()
    for page in athena.get_paginator("list_query_executions").paginate(WorkGroup=wg):
        ids.update(page["QueryExecutionIds"])
    return ids


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """In a workgroup storing results in Athena managed storage, StartQueryExecution refuses a
    ResultConfiguration with InvalidRequestException and starts nothing; the bare query runs.
    """
    athena = ctx.client("athena")
    wg = ctx.unique_name("sim2real-ath-mqr-")
    athena.create_work_group(
        Name=wg,
        Description="sim2real managed query results",
        Configuration={
            "EngineVersion": {"SelectedEngineVersion": "Athena engine version 3"},
            "ManagedQueryResultsConfiguration": {"Enabled": True},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda w=wg: athena.delete_work_group(WorkGroup=w, RecursiveDeleteOption=True))

    conf = athena.get_work_group(WorkGroup=wg)["WorkGroup"]["Configuration"]
    assert conf.get("ManagedQueryResultsConfiguration", {}).get("Enabled") is True, (
        f"workgroup configuration reads {conf!r}, expected managed query results enabled"
    )

    control = athena.start_query_execution(QueryString=_SQL, WorkGroup=wg)["QueryExecutionId"]
    assert _ID.fullmatch(control), f"QueryExecutionId of {len(control)} chars is not a UUID"
    qe = _finished(ctx, athena, control)
    assert qe["Status"]["State"] == "SUCCEEDED", f"the bare query ended {qe['Status']!r}"
    rows = athena.get_query_results(QueryExecutionId=control)["ResultSet"]["Rows"]
    cells = [[c.get("VarCharValue") for c in r["Data"]] for r in rows]
    assert cells == [["seven"], ["7"]], f"the bare query returned {cells!r}"

    got = _refusal(lambda: athena.start_query_execution(
        QueryString=_SQL,
        WorkGroup=wg,
        ResultConfiguration={"EncryptionConfiguration": {"EncryptionOption": "SSE_S3"}},
    ))
    assert got == (
        "InvalidRequestException",
        "ManagedQueryResultsConfiguration and ResultConfiguration cannot be set together.",
    ), f"a query carrying ResultConfiguration was refused with {got!r}"

    # a second bare query started after the refusal brackets it; once the listing shows both
    # controls, any execution the refused request started would show beside them
    after = athena.start_query_execution(QueryString=_SQL, WorkGroup=wg)["QueryExecutionId"]
    qe = _finished(ctx, athena, after)
    assert qe["Status"]["State"] == "SUCCEEDED", f"the later bare query ended {qe['Status']!r}"
    want = {control, after}
    end = time.monotonic() + 60.0
    seen = _executions(athena, wg)
    while not want <= seen and time.monotonic() < end:
        time.sleep(2.0)
        seen = _executions(athena, wg)
    seen |= _executions(athena, wg)
    assert seen == want, (
        f"workgroup lists {len(seen)} execution(s); only the two bare queries should have started"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
