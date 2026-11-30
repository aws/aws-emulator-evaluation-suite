"""start-query-workload-insights-limit-above-500-rejected."""
from __future__ import annotations

import datetime as dt
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-query-workload-insights-limit-above-500-rejected"
GROUP = "query"
SERVICES = ["networkflowmonitor"]

_SCOPE_READY_BUDGET_S = 1200.0
_QUERY_BUDGET_S = 180.0
_SCOPE_GONE_BUDGET_S = 50.0
_MAX_LIMIT = 500


def _seconds_left(ctx, cap: float) -> float:
    """``cap``, cut to the runner's remaining time less a minute kept for teardown."""
    left = ctx.time_left()
    return cap if left is None else max(1.0, min(cap, left - 60.0))


def _poll(read, stop, budget_s: float, label: str):
    """Call ``read`` until ``stop`` accepts its value, waits growing from 2 s to 20 s; raise on timeout."""
    deadline = time.monotonic() + budget_s
    wait = 2.0
    while True:
        got = read()
        if stop(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} still {got!r} after {budget_s:.0f}s")
        time.sleep(wait)
        wait = min(wait * 1.5, 20.0)


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; an accepted call is a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call was accepted: {answer!r}")


def _drop_scope(nfm, scope_id: str, budget_s: float) -> None:
    """Delete the scope, then wait until GetScope no longer finds it or reports DEACTIVATED."""
    try:
        nfm.delete_scope(scopeId=scope_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise

    def read():
        try:
            return nfm.get_scope(scopeId=scope_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return "ABSENT"
            raise

    _poll(read, lambda s: s in ("ABSENT", "DEACTIVATED"), budget_s, "deleted scope")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data", "resource:account-singleton:networkflowmonitor-scope")
def run(ctx) -> None:
    """A workload-insights top contributors query accepts limit 500 and runs to SUCCEEDED, both before
    and after limit 501 is refused with ValidationException naming the 500 bound.
    """
    nfm = ctx.client("networkflowmonitor")
    scope_id = nfm.create_scope(
        targets=[
            {
                "targetIdentifier": {"targetId": {"accountId": ctx.account}, "targetType": "ACCOUNT"},
                "region": ctx.region,
            }
        ],
        tags={"sim2real": CHECK},
    )["scopeId"]
    ctx.on_cleanup(lambda sid=scope_id: _drop_scope(nfm, sid, _seconds_left(ctx, _SCOPE_GONE_BUDGET_S)))

    ready = _poll(
        lambda: nfm.get_scope(scopeId=scope_id)["status"],
        lambda s: s in ("SUCCEEDED", "FAILED"),
        _seconds_left(ctx, _SCOPE_READY_BUDGET_S),
        "scope status",
    )
    assert ready == "SUCCEEDED", f"scope reached {ready!r}, expected SUCCEEDED"

    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    request = {
        "scopeId": scope_id,
        "startTime": now - dt.timedelta(hours=1),
        "endTime": now,
        "metricName": "RETRANSMISSIONS",
        "destinationCategory": "INTRA_AZ",
    }

    at_bound = nfm.start_query_workload_insights_top_contributors(limit=_MAX_LIMIT, **request)["queryId"]
    status = _poll(
        lambda: nfm.get_query_status_workload_insights_top_contributors(scopeId=scope_id, queryId=at_bound)["status"],
        lambda s: s in ("SUCCEEDED", "FAILED", "CANCELED"),
        _seconds_left(ctx, _QUERY_BUDGET_S),
        "query at the limit bound",
    )
    assert status == "SUCCEEDED", f"query with limit {_MAX_LIMIT} ended {status!r}, expected SUCCEEDED"

    over = _MAX_LIMIT + 1
    got = _refusal(lambda: nfm.start_query_workload_insights_top_contributors(limit=over, **request))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{over}' at 'limit' failed to satisfy constraint: "
        f"Member must have value less than or equal to {_MAX_LIMIT}",
    ), f"limit {over} answered {got!r}"

    again = nfm.start_query_workload_insights_top_contributors(limit=_MAX_LIMIT, **request)["queryId"]
    assert again != at_bound, f"a second query at the bound reused queryId {again!r}"
    again_status = _poll(
        lambda: nfm.get_query_status_workload_insights_top_contributors(scopeId=scope_id, queryId=again)["status"],
        lambda s: s in ("SUCCEEDED", "FAILED", "CANCELED"),
        _seconds_left(ctx, _QUERY_BUDGET_S),
        "repeat query at the limit bound",
    )
    assert again_status == "SUCCEEDED", (
        f"after the refusal, a limit {_MAX_LIMIT} query ended {again_status!r}, expected SUCCEEDED"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
