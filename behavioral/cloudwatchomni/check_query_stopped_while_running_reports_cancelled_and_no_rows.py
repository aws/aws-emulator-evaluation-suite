"""query-stopped-while-running-reports-cancelled-and-no-rows."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-stopped-while-running-reports-cancelled-and-no-rows"
GROUP = "telemetry-queries"
SERVICES = ["cloudwatchomni"]

# A grid of n x n generated rows: small enough to finish at once, or large enough to still be
# running when the stop arrives.
_SMALL_N = 2000
_LARGE_N = 80000


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _time_bound() -> str:
    """A predicate holding `@timestamp` to the last two hours, which the default dataset demands."""
    now = datetime.datetime.now(datetime.timezone.utc)
    lo = (now - datetime.timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    hi = (now + datetime.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return f"`@timestamp` BETWEEN to_timestamp('{lo}') AND to_timestamp('{hi}')"


def _grid_sql(n: int, bound: str) -> str:
    """Sums (7a + b) mod 13 over every pair a, b in [0, n)."""
    anchor = f"(SELECT count(*) AS k FROM default WHERE {bound})"
    return (
        f"SELECT sum((a * 7 + b) % 13) AS total "
        f"FROM (SELECT unnest(range(0, {n})) AS a FROM {anchor}) left_side "
        f"CROSS JOIN (SELECT unnest(range(0, {n})) AS b FROM {anchor}) right_side"
    )


def _grid_total(n: int) -> int:
    """The value _grid_sql(n) computes, counted by residue rather than by pair."""
    per_residue = [len(range(r, n, 13)) for r in range(13)]
    total = 0
    for a_res in range(13):
        for b_res in range(13):
            total += per_residue[a_res] * per_residue[b_res] * ((a_res * 7 + b_res) % 13)
    return total


def _settled(ctx, cwo, query_id: str) -> dict:
    """GetTelemetryQueryResults once the query is no longer Running."""
    deadline = time.monotonic() + _budget_s(ctx, 90.0)
    while True:
        answer = cwo.get_telemetry_query_results(queryId=query_id)
        if answer["status"] != "Running":
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"query still Running after its wait; last answer {answer!r}")
        time.sleep(1.0)


def _start(ctx, cwo, session_id: str, sql: str) -> str:
    query_id = cwo.start_telemetry_query(sessionId=session_id, queryString=sql)["queryId"]
    ctx.on_cleanup(_teardown(lambda qid=query_id: cwo.stop_telemetry_query(queryId=qid),
                             "ResourceNotFoundException"))
    return query_id


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A query stopped while it runs ends Cancelled with no rows and stays so across reads and a
    repeated stop, while the same query shape left to run returns its computed total.
    """
    cwo = ctx.client("cloudwatchomni")
    session_id = cwo.start_telemetry_query_session(
        sessionName=ctx.unique_name("sim2real-behav-cwo-cancel-")
    )["sessionId"]
    ctx.on_cleanup(_teardown(lambda: cwo.stop_telemetry_query_session(sessionId=session_id),
                             "ResourceNotFoundException"))
    bound = _time_bound()
    expected = [{"total": str(_grid_total(_SMALL_N))}]

    control_id = _start(ctx, cwo, session_id, _grid_sql(_SMALL_N, bound))
    control = _settled(ctx, cwo, control_id)
    assert (control["status"], control["rows"]) == ("Complete", expected), (
        f"the small grid query should complete with {expected!r}, got "
        f"{control['status']!r} {control['rows']!r}")

    large_id = _start(ctx, cwo, session_id, _grid_sql(_LARGE_N, bound))
    cwo.stop_telemetry_query(queryId=large_id)
    stopped = _settled(ctx, cwo, large_id)
    assert stopped["status"] == "Cancelled", (
        f"a query stopped while running should be Cancelled, got {stopped['status']!r}")
    assert stopped["rows"] == [], (
        f"a cancelled query should return no rows, got {stopped['rows']!r}")

    reads = [cwo.get_telemetry_query_results(queryId=large_id) for _ in range(3)]
    seen = [(r["status"], r["rows"]) for r in reads]
    assert seen == [("Cancelled", [])] * 3, f"repeated reads of the cancelled query gave {seen!r}"

    cwo.stop_telemetry_query(queryId=large_id)
    again = cwo.get_telemetry_query_results(queryId=large_id)
    assert (again["status"], again["rows"]) == ("Cancelled", []), (
        f"stopping a cancelled query again changed it to {again['status']!r} {again['rows']!r}")

    rerun_id = _start(ctx, cwo, session_id, _grid_sql(_SMALL_N, bound))
    rerun = _settled(ctx, cwo, rerun_id)
    assert (rerun["status"], rerun["rows"]) == ("Complete", expected), (
        f"after the cancellation the session should still complete the small query with "
        f"{expected!r}, got {rerun['status']!r} {rerun['rows']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
