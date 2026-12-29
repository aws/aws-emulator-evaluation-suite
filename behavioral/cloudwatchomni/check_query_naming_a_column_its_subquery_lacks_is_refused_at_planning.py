"""query-naming-a-column-its-subquery-lacks-is-refused-at-planning."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-naming-a-column-its-subquery-lacks-is-refused-at-planning"
GROUP = "telemetry-queries"
SERVICES = ["cloudwatchomni"]

_SLOTS = 6


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn()`` raises; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused, but it returned {answer!r}")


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


def _bound() -> str:
    """Holds `@timestamp` to the last two hours, as a query over the default dataset must."""
    now = datetime.datetime.now(datetime.timezone.utc)
    lo = (now - datetime.timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    hi = (now + datetime.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return f"`@timestamp` BETWEEN to_timestamp('{lo}') AND to_timestamp('{hi}')"


def _picks_sql(column: str, bound: str) -> str:
    """Sums ``picks.<column>`` over a derived table whose only column is ``slot``."""
    anchor = f"(SELECT count(*) AS k FROM default WHERE {bound})"
    return f"SELECT sum(picks.{column}) AS s FROM (SELECT unnest(range(0, {_SLOTS})) AS slot FROM {anchor}) picks"


def _finished(ctx, cwo, session_id: str, sql: str) -> dict:
    """Starts ``sql`` and returns GetTelemetryQueryResults once it is no longer Running."""
    query_id = cwo.start_telemetry_query(sessionId=session_id, queryString=sql)["queryId"]
    ctx.on_cleanup(_teardown(lambda qid=query_id: cwo.stop_telemetry_query(queryId=qid),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + _budget_s(ctx, 60.0)
    while True:
        answer = cwo.get_telemetry_query_results(queryId=query_id)
        if answer["status"] != "Running":
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"query still Running at its deadline; last answer {answer!r}")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A query naming a column its derived table does not produce is refused at planning with the
    table's valid fields, while a field absent from the schemaless default dataset reads as null.
    """
    cwo = ctx.client("cloudwatchomni")
    session_id = cwo.start_telemetry_query_session(
        sessionName=ctx.unique_name("sim2real-behav-cwo-plan-")
    )["sessionId"]
    ctx.on_cleanup(_teardown(lambda: cwo.stop_telemetry_query_session(sessionId=session_id),
                             "ResourceNotFoundException"))
    bound = _bound()
    expected = [{"s": str(sum(range(_SLOTS)))}]

    control = _finished(ctx, cwo, session_id, _picks_sql("slot", bound))
    assert (control["status"], control["rows"]) == ("Complete", expected), (
        f"summing the derived column should complete with {expected!r}, got "
        f"{control['status']!r} {control['rows']!r}")

    missing = "lane"
    refused = _refusal(lambda: cwo.start_telemetry_query(
        sessionId=session_id, queryString=_picks_sql(missing, bound)))
    assert refused == ("ValidationException",
                       f"Schema error: No field named picks.{missing}. Valid fields are picks.slot."), (
        f"a column the derived table lacks should be refused at planning, got {refused!r}")

    absent_field = ctx.unique_name("sim2real_field_").replace("-", "_")
    loose = _finished(ctx, cwo, session_id,
                      f"SELECT count(`{absent_field}`) AS n FROM default WHERE {bound}")
    assert (loose["status"], loose["rows"]) == ("Complete", [{"n": "0"}]), (
        f"a field no record carries should count zero over the default dataset, got "
        f"{loose['status']!r} {loose['rows']!r}")

    again = _finished(ctx, cwo, session_id, _picks_sql("slot", bound))
    assert (again["status"], again["rows"]) == ("Complete", expected), (
        f"after the refusal the session should still complete the valid query with {expected!r}, "
        f"got {again['status']!r} {again['rows']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
