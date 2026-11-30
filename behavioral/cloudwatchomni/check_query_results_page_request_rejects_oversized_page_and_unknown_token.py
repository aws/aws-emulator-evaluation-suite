"""query-results-page-request-rejects-oversized-page-and-unknown-token."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-results-page-request-rejects-oversized-page-and-unknown-token"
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


def _last_hour() -> str:
    """A `@timestamp` predicate from one hour ago to five minutes ahead, joined to a contradiction
    so it matches no record and count(*) is 0 whatever the account holds."""
    now = datetime.datetime.now(datetime.timezone.utc)
    lo = (now - datetime.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    hi = (now + datetime.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return f"`@timestamp` BETWEEN to_timestamp('{lo}') AND to_timestamp('{hi}') AND 1 = 0"


def _rows(answer: dict) -> list:
    return sorted((r.get("tag"), r.get("v")) for r in answer["rows"])


@tags(
    "axis:rejection", "cap:c2", "cap:c3", "concern:negative-classes", "concern:data-plane",
    "plane:data", "dp:api",
)
def run(ctx) -> None:
    """GetTelemetryQueryResults refuses maxResults 1001 and a nextToken it never issued.

    Both are ValidationException with their own message, while maxResults 1000 pages the same rows.
    Reference: https://docs.aws.amazon.com/cloudwatch-omni/latest/APIReference/API_GetTelemetryQueryResults.html
    """
    cwo = ctx.client("cloudwatchomni")
    session = cwo.start_telemetry_query_session(
        sessionName=ctx.unique_name("sim2real-behav-cwo-pgreq-")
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

    bound = _last_hour()
    sql = (
        f"SELECT 'left' AS tag, count(*) + 11 AS v FROM default WHERE {bound} UNION ALL "
        f"SELECT 'right' AS tag, count(*) + 22 AS v FROM default WHERE {bound}"
    )
    query_id = cwo.start_telemetry_query(sessionId=session, queryString=sql)["queryId"]
    assert isinstance(query_id, str) and _ID_SHAPE.match(query_id), (
        f"StartTelemetryQuery minted a queryId of shape {type(query_id).__name__}"
        f" length {len(str(query_id))}, not 1-64 of [a-z0-9-]"
    )

    left = ctx.time_left()
    limit = 120.0 if left is None else max(1.0, min(120.0, left - 5.0))
    deadline = time.monotonic() + limit
    while True:
        control = cwo.get_telemetry_query_results(queryId=query_id, maxResults=1000)
        if control["status"] != "Running":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"query still Running after {limit:.0f}s")
        time.sleep(1)
    assert control["status"] == "Complete", f"query ended as {control['status']!r}"
    want = [("left", "11"), ("right", "22")]
    assert _rows(control) == want, f"maxResults=1000 returned {_rows(control)!r}, expected {want!r}"

    got = _refusal(lambda: cwo.get_telemetry_query_results(queryId=query_id, maxResults=1001))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at 'maxResults' failed to satisfy constraint: "
        "Member must have value less than or equal to 1000",
    ), f"maxResults=1001 was refused as {got!r}"

    got = _refusal(
        lambda: cwo.get_telemetry_query_results(queryId=query_id, nextToken="never-issued-token")
    )
    assert got == ("ValidationException", "Invalid nextToken"), (
        f"a nextToken the service never issued was refused as {got!r}"
    )

    again = cwo.get_telemetry_query_results(queryId=query_id, maxResults=1000)
    assert again["status"] == "Complete" and _rows(again) == want, (
        f"after the refusals the query reads {again['status']!r} with {_rows(again)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
