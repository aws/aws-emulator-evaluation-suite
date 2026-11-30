"""query-results-reject-a-next-token-they-did-not-issue."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-results-reject-a-next-token-they-did-not-issue"
GROUP = "telemetry-queries"
SERVICES = ["cloudwatchomni"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn()`` raises; an accepted call fails the check."""
    try:
        accepted = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted, expected a refusal: {accepted!r}")


def _wait_s(ctx, cap_s: float) -> float:
    """cap_s, shortened so the wait ends 5 s before the runner's own deadline."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _first_page(ctx, cwo, query_id: str) -> dict:
    """Page one (two rows) of the query, once it is no longer Running."""
    give_up = time.monotonic() + _wait_s(ctx, 120.0)
    while True:
        answer = cwo.get_telemetry_query_results(queryId=query_id, maxResults=2)
        if answer["status"] != "Running":
            return answer
        if time.monotonic() > give_up:
            raise AssertionError(f"query {query_id} was still Running when its wait ran out")
        time.sleep(1.0)


def _flip(token: str) -> str:
    """The token with one character in its middle replaced."""
    at = len(token) // 2
    return token[:at] + ("Q" if token[at] != "Q" else "R") + token[at + 1:]


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """GetTelemetryQueryResults refuses a nextToken it never issued, an altered copy of an issued
    one included, as Invalid nextToken, while the issued token keeps returning the next page.
    """
    cwo = ctx.client("cloudwatchomni")
    session_id = cwo.start_telemetry_query_session(
        sessionName=ctx.unique_name("sim2real-behav-cwo-token-")
    )["sessionId"]
    ctx.on_cleanup(_teardown(lambda: cwo.stop_telemetry_query_session(sessionId=session_id),
                             "ResourceNotFoundException"))
    query = (
        "SELECT unnest(make_array('kiwi', 'fig', 'lime', 'date')) AS v FROM (SELECT count(*) AS n "
        "FROM default WHERE `@timestamp` BETWEEN NOW() - INTERVAL '1' HOUR AND NOW()) ORDER BY v"
    )
    query_id = cwo.start_telemetry_query(sessionId=session_id, queryString=query)["queryId"]

    first = _first_page(ctx, cwo, query_id)
    assert first["status"] == "Complete", f"query ended {first['status']!r}, expected Complete"
    assert first["rows"] == [{"v": "date"}, {"v": "fig"}], f"page one was {first['rows']!r}"
    issued = first.get("nextToken")
    assert issued, f"page one of four rows at two per page carried no nextToken: {first!r}"

    second = cwo.get_telemetry_query_results(queryId=query_id, maxResults=2, nextToken=issued)
    want = [{"v": "kiwi"}, {"v": "lime"}]
    assert second["rows"] == want, f"the issued token returned {second['rows']!r}, expected {want!r}"

    for label, forged in (("made-up", "sim2real-page-2"), ("altered", _flip(issued))):
        got = _refusal(lambda t=forged: cwo.get_telemetry_query_results(
            queryId=query_id, maxResults=2, nextToken=t))
        assert got == ("ValidationException", "Invalid nextToken"), (
            f"a {label} nextToken was answered {got!r}"
        )

    again = cwo.get_telemetry_query_results(queryId=query_id, maxResults=2, nextToken=issued)
    assert again["rows"] == want, f"after the refusals the issued token returned {again['rows']!r}"
    assert "nextToken" not in again, f"the last page carried a nextToken: {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
