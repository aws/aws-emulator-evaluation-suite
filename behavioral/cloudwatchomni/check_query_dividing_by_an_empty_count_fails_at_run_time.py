"""query-dividing-by-an-empty-count-fails-at-run-time."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-dividing-by-an-empty-count-fails-at-run-time"
GROUP = "telemetry-queries"
SERVICES = ["cloudwatchomni"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _well_formed_id(kind: str, value: str) -> str:
    """value, once it matches the lowercase-alphanumeric-and-hyphen id form of at most 64 characters."""
    assert re.fullmatch(r"[a-z0-9-]{1,64}", value), (
        f"expected a {kind} id matching [a-z0-9-]{{1,64}}, got {len(value)} characters of another form"
    )
    return value


def _refusal(call) -> tuple[str, str]:
    """The (code, message) a call is refused with; raises if the call is accepted."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call was accepted: {sorted(answer)!r}")


def _budget_s(ctx, cap_s: float) -> float:
    """cap_s, shortened to the runner's remaining time less a margin for the failure message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _bounded_by_last_half_hour() -> str:
    """A `@timestamp` predicate over the last thirty minutes, the bound the default dataset needs."""
    now = datetime.datetime.now(datetime.timezone.utc)
    lo = (now - datetime.timedelta(minutes=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
    hi = (now + datetime.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return f"`@timestamp` BETWEEN to_timestamp('{lo}') AND to_timestamp('{hi}')"


def _settled(ctx, cwo, query_id: str) -> dict:
    """The first GetTelemetryQueryResults answer whose status is no longer Running."""
    deadline = time.monotonic() + _budget_s(ctx, 90.0)
    while True:
        answer = cwo.get_telemetry_query_results(queryId=query_id)
        if answer["status"] != "Running":
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"query still Running at its deadline: {answer!r}")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A query that passes planning but divides by a zero count is accepted, then ends Failed with no
    rows and stays Failed, while its neighbour dividing by count + 1 completes in the same session;
    once the session is stopped, it refuses a further query as terminated.
    """
    cwo = ctx.client("cloudwatchomni")
    session_id = _well_formed_id("session", cwo.start_telemetry_query_session(
        sessionName=ctx.unique_name("sim2real-behav-cwo-divq-")
    )["sessionId"])
    ctx.on_cleanup(_teardown(lambda sid=session_id: cwo.stop_telemetry_query_session(sessionId=sid),
                             "ResourceNotFoundException"))
    # No record carries a message equal to a name minted for this run, so the count is zero by construction.
    scope = f"{_bounded_by_last_half_hour()} AND `@message` = '{ctx.unique_name('sim2real-no-such-message-')}'"
    safe_sql = f"SELECT 1 / (count(*) + 1) AS ratio FROM default WHERE {scope}"
    broken_sql = f"SELECT 1 / count(*) AS ratio FROM default WHERE {scope}"

    def start(sql: str) -> str:
        started = cwo.start_telemetry_query(sessionId=session_id, queryString=sql)
        assert started["sessionId"] == session_id, "the accepted query names a session other than its own"
        return _well_formed_id("query", started["queryId"])

    control = _settled(ctx, cwo, start(safe_sql))
    assert (control["status"], control["rows"]) == ("Complete", [{"ratio": "1"}]), (
        f"dividing by count + 1 over no matching record should complete with ratio 1, got "
        f"{control['status']!r} {control.get('rows')!r}"
    )

    failed_id = start(broken_sql)
    failed = _settled(ctx, cwo, failed_id)
    assert failed["status"] == "Failed", f"dividing by a zero count should end Failed, got {failed!r}"
    assert failed["rows"] == [], f"a failed query should answer an empty rows list, got {failed['rows']!r}"

    again = cwo.get_telemetry_query_results(queryId=failed_id)
    assert (again["status"], again["rows"]) == ("Failed", []), (
        f"a second read of the failed query should still be Failed with no rows, got "
        f"{again['status']!r} {again['rows']!r}"
    )

    after = _settled(ctx, cwo, start(safe_sql))
    assert (after["status"], after["rows"]) == ("Complete", [{"ratio": "1"}]), (
        f"the session should still run the neighbour query after a failure, got "
        f"{after['status']!r} {after.get('rows')!r}"
    )

    cwo.stop_telemetry_query_session(sessionId=session_id)
    refused = _refusal(lambda: cwo.start_telemetry_query(sessionId=session_id, queryString=safe_sql))
    assert refused == (
        "ValidationException",
        "Session has been terminated. Please call StartSession to create a new session.",
    ), f"a query in the stopped session should be refused as terminated, got {refused!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
