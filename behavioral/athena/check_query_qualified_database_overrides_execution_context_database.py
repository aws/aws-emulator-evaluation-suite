"""query-qualified-database-overrides-execution-context-database."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags

CHECK = "query-qualified-database-overrides-execution-context-database"
GROUP = "data-plane"
SERVICES = ["athena"]

_DONE = ("SUCCEEDED", "FAILED", "CANCELLED")
_QID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _wait(ctx, athena, qid: str) -> dict:
    """Read the execution until it is terminal, within the time the check has left."""
    left = ctx.time_left()
    cap = 240.0 if left is None else max(20.0, min(240.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        qe = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
        if qe["Status"]["State"] in _DONE:
            return qe
        if time.monotonic() > deadline:
            raise AssertionError(f"query stayed {qe['Status']['State']!r} for {cap:.0f}s")
        time.sleep(1.0)


def _run(ctx, athena, wg: str, sql: str, **extra) -> dict:
    qid = athena.start_query_execution(QueryString=sql, WorkGroup=wg, **extra)["QueryExecutionId"]
    assert _QID.fullmatch(qid), f"QueryExecutionId of {len(qid)} chars is not a UUID"
    qe = _wait(ctx, athena, qid)
    assert qe["Status"]["State"] == "SUCCEEDED", f"{sql!r} {extra!r} ended {qe['Status']!r}"
    return qe


def _values(athena, qid: str) -> list:
    rows = athena.get_query_results(QueryExecutionId=qid)["ResultSet"]["Rows"]
    return [[c.get("VarCharValue") for c in r["Data"]] for r in rows]


def _drop_db(ctx, athena, wg: str, db: str) -> None:
    _run(ctx, athena, wg, f"DROP DATABASE IF EXISTS {db} CASCADE")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A database named in the query string wins over QueryExecutionContext.Database, while an
    unqualified name still resolves in the context database, which stays recorded on the execution.
    """
    athena = ctx.client("athena")
    wg = ctx.unique_name("sim2real-ath-dbov-")
    athena.create_work_group(
        Name=wg,
        Description="sim2real database resolution",
        Configuration={
            "EngineVersion": {"SelectedEngineVersion": "Athena engine version 3"},
            "ManagedQueryResultsConfiguration": {"Enabled": True},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda w=wg: athena.delete_work_group(WorkGroup=w, RecursiveDeleteOption=True))

    stem = ctx.unique_name("sim2real_dbov_").lower().replace("-", "_")
    first, second = f"{stem}_left", f"{stem}_right"
    for db, marker in ((first, "left"), (second, "right")):
        ctx.on_cleanup(lambda d=db: _drop_db(ctx, athena, wg, d))
        _run(ctx, athena, wg, f"CREATE DATABASE {db}")
        _run(ctx, athena, wg, f"CREATE VIEW {db}.marker AS SELECT '{marker}' AS side")

    plain = _run(ctx, athena, wg, "SELECT side FROM marker",
                 QueryExecutionContext={"Database": first})
    got = _values(athena, plain["QueryExecutionId"])
    assert got == [["side"], ["left"]], f"unqualified read in the first database returned {got!r}"

    crossed = _run(ctx, athena, wg, f"SELECT side FROM {second}.marker",
                   QueryExecutionContext={"Database": first})
    got = _values(athena, crossed["QueryExecutionId"])
    assert got == [["side"], ["right"]], (
        f"query naming the second database under a first-database context returned {got!r}"
    )
    assert crossed["QueryExecutionContext"].get("Database") == first, (
        f"execution recorded context {crossed['QueryExecutionContext']!r}, expected database {first!r}"
    )

    back = _run(ctx, athena, wg, f"SELECT side FROM {first}.marker",
                QueryExecutionContext={"Database": second})
    got = _values(athena, back["QueryExecutionId"])
    assert got == [["side"], ["left"]], (
        f"query naming the first database under a second-database context returned {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
