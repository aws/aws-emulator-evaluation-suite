"""stop-query-rejects-an-unknown-query-id-as-not-found."""
from __future__ import annotations

import datetime
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-query-rejects-an-unknown-query-id-as-not-found"
GROUP = "telemetry-queries"
SERVICES = ["cloudwatchomni"]
_ID_SHAPE = re.compile(r"^[a-z0-9-]{1,64}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple:
    """(code, message) of the error ``call()`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, answering {answer!r}")


def _recent_window() -> str:
    """A `@timestamp` predicate from one hour ago to five minutes ahead, joined to a contradiction
    so it matches no record and count(*) is 0 whatever the account holds."""
    now = datetime.datetime.now(datetime.timezone.utc)
    lo = (now - datetime.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    hi = (now + datetime.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return f"`@timestamp` BETWEEN to_timestamp('{lo}') AND to_timestamp('{hi}') AND 1 = 0"


def _finished(ctx, cwo, query_id: str) -> dict:
    """Poll the query's results until it leaves Running; raise at the deadline."""
    left = ctx.time_left()
    limit = 120.0 if left is None else max(1.0, min(120.0, left - 5.0))
    deadline = time.monotonic() + limit
    while True:
        answer = cwo.get_telemetry_query_results(queryId=query_id)
        if answer["status"] != "Running":
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"query still Running after {limit:.0f}s")
        time.sleep(1)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """StopTelemetryQuery answers ResourceNotFoundException for a query id never started.

    The caller's own finished query accepts the stop and keeps its rows; the unknown id stays unknown.
    Reference: https://docs.aws.amazon.com/cloudwatch-omni/latest/APIReference/API_StopTelemetryQuery.html
    """
    cwo = ctx.client("cloudwatchomni")
    session = cwo.start_telemetry_query_session(
        sessionName=ctx.unique_name("sim2real-behav-cwo-stopq-")
    )["sessionId"]
    ctx.on_cleanup(
        _teardown(
            lambda sid=session: cwo.stop_telemetry_query_session(sessionId=sid),
            "ResourceNotFoundException",
        )
    )
    assert isinstance(session, str) and _ID_SHAPE.match(session), (
        f"StartTelemetryQuerySession minted a sessionId of shape {type(session).__name__}"
        f" length {len(str(session))}, not 1-64 of [a-z0-9-]"
    )

    sql = f"SELECT count(*) * 3 + 5 AS total FROM default WHERE {_recent_window()}"
    query_id = cwo.start_telemetry_query(sessionId=session, queryString=sql)["queryId"]
    assert isinstance(query_id, str) and _ID_SHAPE.match(query_id), (
        f"StartTelemetryQuery minted a queryId of shape {type(query_id).__name__}"
        f" length {len(str(query_id))}, not 1-64 of [a-z0-9-]"
    )
    done = _finished(ctx, cwo, query_id)
    assert done["status"] == "Complete", f"query ended as {done['status']!r}"
    assert done["rows"] == [{"total": "5"}], f"query returned {done['rows']!r}, expected total 5"

    unknown = str(uuid.uuid4())
    got = _refusal(lambda: cwo.stop_telemetry_query(queryId=unknown))
    assert got == ("ResourceNotFoundException", "Query not found"), (
        f"stopping a query id never started answered {got!r}"
    )

    stopped = cwo.stop_telemetry_query(queryId=query_id)
    stopped.pop("ResponseMetadata", None)
    assert stopped == {}, f"stopping the check's own query answered {stopped!r}"

    after = cwo.get_telemetry_query_results(queryId=query_id)
    assert after["status"] == "Complete" and after["rows"] == [{"total": "5"}], (
        f"after its stop the query reads {after['status']!r} with {after['rows']!r}"
    )

    got = _refusal(lambda: cwo.get_telemetry_query_results(queryId=unknown))
    assert got == ("ResourceNotFoundException", "Query not found"), (
        f"reading results of the unknown query id answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
