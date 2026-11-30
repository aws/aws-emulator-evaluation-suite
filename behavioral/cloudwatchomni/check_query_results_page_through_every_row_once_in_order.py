"""query-results-page-through-every-row-once-in-order."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-results-page-through-every-row-once-in-order"
GROUP = "telemetry-queries"
SERVICES = ["cloudwatchomni"]

PAGE = 3
PICKED = [412, 857, 136, 690, 273, 958, 521]
ROWS = len(PICKED)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, cap_s: float) -> float:
    """cap_s, shortened so the wait ends 5 s before the runner's own deadline."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _settled(ctx, cwo, query_id: str, **page) -> dict:
    """The first GetTelemetryQueryResults answer whose status is no longer Running."""
    give_up = time.monotonic() + _wait_s(ctx, 120.0)
    while True:
        answer = cwo.get_telemetry_query_results(queryId=query_id, **page)
        if answer["status"] != "Running":
            return answer
        if time.monotonic() > give_up:
            raise AssertionError(f"query {query_id} was still Running when its wait ran out")
        time.sleep(1.0)


def _values(answer: dict) -> list[int]:
    return [int(row["v"]) for row in answer.get("rows", [])]


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Paging a completed query's rows by nextToken returns every row exactly once in ORDER BY
    order, a page short of maxResults only at the end, and no nextToken on the last page.
    """
    cwo = ctx.client("cloudwatchomni")
    session_id = cwo.start_telemetry_query_session(
        sessionName=ctx.unique_name("sim2real-behav-cwo-pages-")
    )["sessionId"]
    ctx.on_cleanup(_teardown(lambda: cwo.stop_telemetry_query_session(sessionId=session_id),
                             "ResourceNotFoundException"))

    literal = ", ".join(str(v) for v in PICKED)
    query = (
        f"SELECT unnest(make_array({literal})) AS v FROM (SELECT count(*) AS n FROM default "
        "WHERE `@timestamp` BETWEEN NOW() - INTERVAL '1' HOUR AND NOW()) ORDER BY v DESC"
    )
    query_id = cwo.start_telemetry_query(sessionId=session_id, queryString=query)["queryId"]
    expected = sorted(PICKED, reverse=True)

    first = _settled(ctx, cwo, query_id, maxResults=PAGE)
    assert first["status"] == "Complete", f"query ended {first['status']!r}, expected Complete"
    pages = [_values(first)]
    token = first.get("nextToken")
    while token is not None:
        assert len(pages) <= ROWS, f"paging did not end after {len(pages)} pages: {pages!r}"
        answer = cwo.get_telemetry_query_results(queryId=query_id, maxResults=PAGE, nextToken=token)
        pages.append(_values(answer))
        token = answer.get("nextToken")

    assert [len(p) for p in pages] == [3, 3, 1], f"page sizes {[len(p) for p in pages]!r}, expected [3, 3, 1]"
    joined = [v for p in pages for v in p]
    assert joined == expected, f"paged rows {joined!r} differ from the descending values {expected!r}"

    whole = cwo.get_telemetry_query_results(queryId=query_id, maxResults=ROWS)
    assert _values(whole) == expected, f"one page of {ROWS} held {_values(whole)!r}, expected {expected!r}"
    assert "nextToken" not in whole, "a page holding every row still carried a nextToken"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
