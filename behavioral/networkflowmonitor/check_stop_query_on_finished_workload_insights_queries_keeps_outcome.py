"""stop-query-on-finished-workload-insights-queries-keeps-outcome."""
from __future__ import annotations

import datetime as dt
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-query-on-finished-workload-insights-queries-keeps-outcome"
GROUP = "query"
SERVICES = ["networkflowmonitor"]

_SCOPE_READY_BUDGET_S = 1200.0
_QUERY_BUDGET_S = 180.0
_SCOPE_GONE_BUDGET_S = 50.0
_FINISHED = ("SUCCEEDED", "FAILED", "CANCELED")


def _seconds_left(ctx, cap: float) -> float:
    """``cap``, shortened to what the runner still allows minus a margin for teardown."""
    left = ctx.time_left()
    return cap if left is None else max(1.0, min(cap, left - 60.0))


def _until(read, done, budget_s: float, what: str):
    """Read until ``done(value)`` holds, backing off from 2 s to 20 s; raise naming the last value."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _remove_scope(nfm, scope_id: str, budget_s: float) -> None:
    """Delete the scope and read GetScope until it is gone or DEACTIVATED."""
    try:
        nfm.delete_scope(scopeId=scope_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise

    def state():
        try:
            return nfm.get_scope(scopeId=scope_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return "GONE"
            raise

    _until(state, lambda s: s in ("GONE", "DEACTIVATED"), budget_s, "scope deletion")


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data",
      "resource:account-singleton:networkflowmonitor-scope")
def run(ctx) -> None:
    """Stopping a workload-insights query, of either kind, after it SUCCEEDED is accepted: its status
    stays SUCCEEDED, the data query still reports unit Bytes, and both result sets, even when empty,
    read back unchanged.
    """
    nfm = ctx.client("networkflowmonitor")
    own_account = {"targetId": {"accountId": ctx.account}, "targetType": "ACCOUNT"}
    created = nfm.create_scope(
        targets=[{"targetIdentifier": own_account, "region": ctx.region}],
        tags={"sim2real": CHECK},
    )
    scope_id = created["scopeId"]
    ctx.on_cleanup(lambda sid=scope_id: _remove_scope(nfm, sid, _seconds_left(ctx, _SCOPE_GONE_BUDGET_S)))

    scope_status = _until(
        lambda: nfm.get_scope(scopeId=scope_id)["status"],
        lambda s: s in ("SUCCEEDED", "FAILED"),
        _seconds_left(ctx, _SCOPE_READY_BUDGET_S),
        "scope activation",
    )
    assert scope_status == "SUCCEEDED", f"scope ended {scope_status!r}, expected SUCCEEDED"

    end = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    window = {
        "scopeId": scope_id,
        "startTime": end - dt.timedelta(hours=2),
        "endTime": end,
        "metricName": "DATA_TRANSFERRED",
        "destinationCategory": "UNCLASSIFIED",
    }

    rows_query = nfm.start_query_workload_insights_top_contributors(**window)["queryId"]
    series_query = nfm.start_query_workload_insights_top_contributors_data(**window)["queryId"]
    assert rows_query != series_query, f"both query kinds returned the same queryId {rows_query!r}"

    rows_status = _until(
        lambda: nfm.get_query_status_workload_insights_top_contributors(scopeId=scope_id, queryId=rows_query)["status"],
        lambda s: s in _FINISHED,
        _seconds_left(ctx, _QUERY_BUDGET_S),
        "top contributors query",
    )
    assert rows_status == "SUCCEEDED", f"top contributors query ended {rows_status!r}, expected SUCCEEDED"
    series_status = _until(
        lambda: nfm.get_query_status_workload_insights_top_contributors_data(scopeId=scope_id, queryId=series_query)[
            "status"
        ],
        lambda s: s in _FINISHED,
        _seconds_left(ctx, _QUERY_BUDGET_S),
        "top contributors data query",
    )
    assert series_status == "SUCCEEDED", f"top contributors data query ended {series_status!r}, expected SUCCEEDED"

    rows_before = nfm.get_query_results_workload_insights_top_contributors(scopeId=scope_id, queryId=rows_query)
    series_before = nfm.get_query_results_workload_insights_top_contributors_data(scopeId=scope_id, queryId=series_query)
    assert series_before["unit"] == "Bytes", (
        f"DATA_TRANSFERRED series reported unit {series_before['unit']!r}, expected 'Bytes'"
    )

    nfm.stop_query_workload_insights_top_contributors(scopeId=scope_id, queryId=rows_query)
    nfm.stop_query_workload_insights_top_contributors_data(scopeId=scope_id, queryId=series_query)

    rows_after_status = nfm.get_query_status_workload_insights_top_contributors(scopeId=scope_id, queryId=rows_query)[
        "status"
    ]
    assert rows_after_status == "SUCCEEDED", (
        f"stopping a finished top contributors query moved it to {rows_after_status!r}, expected SUCCEEDED"
    )
    series_after_status = nfm.get_query_status_workload_insights_top_contributors_data(
        scopeId=scope_id, queryId=series_query
    )["status"]
    assert series_after_status == "SUCCEEDED", (
        f"stopping a finished top contributors data query moved it to {series_after_status!r}, expected SUCCEEDED"
    )

    rows_after = nfm.get_query_results_workload_insights_top_contributors(scopeId=scope_id, queryId=rows_query)
    assert rows_after["topContributors"] == rows_before["topContributors"], (
        f"top contributors changed across the stop: {rows_before['topContributors']!r} "
        f"then {rows_after['topContributors']!r}"
    )
    series_after = nfm.get_query_results_workload_insights_top_contributors_data(scopeId=scope_id, queryId=series_query)
    assert (series_after["unit"], series_after["datapoints"]) == (series_before["unit"], series_before["datapoints"]), (
        f"top contributors data changed across the stop: {series_before['unit']!r}/{series_before['datapoints']!r} "
        f"then {series_after['unit']!r}/{series_after['datapoints']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
