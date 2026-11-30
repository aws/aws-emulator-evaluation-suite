"""query-lists-rows-of-a-view-created-just-before-in-order."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-lists-rows-of-a-view-created-just-before-in-order"
GROUP = "views"
SERVICES = ["cloudwatchomni"]
PICKED = [734, 218, 965, 341, 587]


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


def _rows(ctx, cwo, query_id: str) -> list:
    """The rows of a query once it has completed."""
    give_up = time.monotonic() + _wait_s(ctx, 120.0)
    while True:
        answer = cwo.get_telemetry_query_results(queryId=query_id)
        if answer["status"] != "Running":
            assert answer["status"] == "Complete", f"query ended {answer['status']!r}: {answer!r}"
            return answer.get("rows", [])
        if time.monotonic() > give_up:
            raise AssertionError(f"query {query_id} was still Running when its wait ran out")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A query started right after CreateView lists exactly the rows the view just defined, in
    the query's ORDER BY order, ascending and descending alike.
    """
    cwo = ctx.client("cloudwatchomni")
    session_id = cwo.start_telemetry_query_session(
        sessionName=ctx.unique_name("sim2real-behav-cwo-vorder-")
    )["sessionId"]
    ctx.on_cleanup(_teardown(lambda: cwo.stop_telemetry_query_session(sessionId=session_id),
                             "ResourceNotFoundException"))
    name = ctx.unique_name("view.sim2realbehavcwoorder")
    literal = ", ".join(str(v) for v in PICKED)
    cwo.create_view(name=name, definition=(
        f"SELECT unnest(make_array({literal})) AS v FROM (SELECT count(*) AS n FROM default "
        "WHERE `@timestamp` BETWEEN NOW() - INTERVAL '1' HOUR AND NOW())"
    ))
    ctx.on_cleanup(_teardown(lambda: cwo.delete_view(name=name), "ResourceNotFoundException"))

    up = cwo.start_telemetry_query(sessionId=session_id, queryString=f"SELECT v FROM `{name}` ORDER BY v ASC")
    rows = _rows(ctx, cwo, up["queryId"])
    want = [{"v": str(v)} for v in sorted(PICKED)]
    assert rows == want, f"ascending, the view's rows came back as {rows!r}, expected {want!r}"

    down = cwo.start_telemetry_query(
        sessionId=session_id, queryString=f"SELECT v FROM `{name}` ORDER BY v DESC LIMIT 2"
    )
    rows = _rows(ctx, cwo, down["queryId"])
    want = [{"v": str(v)} for v in sorted(PICKED, reverse=True)[:2]]
    assert rows == want, f"the two largest rows came back as {rows!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
