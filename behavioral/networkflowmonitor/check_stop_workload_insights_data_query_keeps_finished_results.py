"""stop-workload-insights-data-query-keeps-finished-results."""
from __future__ import annotations

import datetime as dt
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-workload-insights-data-query-keeps-finished-results"
GROUP = "query"
SERVICES = ["networkflowmonitor"]

_SCOPE_READY_BUDGET_S = 900
_SCOPE_GONE_BUDGET_S = 300
_QUERY_BUDGET_S = 300
_UUID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")


def _await(read, finished, budget_s: float, ctx, label: str):
    """Read until ``finished`` holds, bounded by the budget and the check's remaining time."""
    remaining = ctx.time_left()
    if remaining is not None:
        budget_s = min(budget_s, max(remaining - 30, 1))
    stop_at = time.monotonic() + budget_s
    while True:
        value = read()
        if finished(value):
            return value
        if time.monotonic() >= stop_at:
            raise AssertionError(f"{label} was still {value!r} after {budget_s:.0f}s")
        time.sleep(2)


def _assert_datapoint(point: dict) -> None:
    """A datapoint carries a label and one numeric value per timestamp."""
    assert isinstance(point["label"], str) and point["label"], f"datapoint label was {point['label']!r}"
    stamps, values = point["timestamps"], point["values"]
    assert len(stamps) == len(values), (
        f"datapoint {point['label']!r} has {len(stamps)} timestamps but {len(values)} values"
    )
    assert all(isinstance(t, dt.datetime) for t in stamps), f"non-timestamp in {stamps!r}"
    assert all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in values), (
        f"non-numeric value in {values!r}"
    )


def _scope_status(nfm, scope_id: str) -> str:
    try:
        return nfm.get_scope(scopeId=scope_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "ABSENT"
        raise


def _remove_scope(nfm, scope_id: str) -> None:
    """Delete the scope unless it is already gone or going."""
    if _scope_status(nfm, scope_id) in ("ABSENT", "DEACTIVATING", "DEACTIVATED"):
        return
    try:
        nfm.delete_scope(scopeId=scope_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data",
      "resource:account-singleton:networkflowmonitor-scope")
def run(ctx) -> None:
    """StopQueryWorkloadInsightsTopContributorsData on a finished data query is accepted and leaves
    it SUCCEEDED with the same Bytes-unit series; any datapoint the series holds is a label with
    paired timestamps and numeric values.
    """
    nfm = ctx.client("networkflowmonitor")
    scope_id = nfm.create_scope(
        targets=[{
            "targetIdentifier": {"targetId": {"accountId": ctx.account}, "targetType": "ACCOUNT"},
            "region": ctx.region,
        }],
        tags={"sim2real": CHECK},
    )["scopeId"]
    ctx.on_cleanup(lambda sid=scope_id: _remove_scope(nfm, sid))
    assert _UUID.fullmatch(scope_id), f"CreateScope answered a scope id of {len(scope_id)} characters, not a UUID"

    def scope_now() -> str:
        state = _scope_status(nfm, scope_id)
        assert state != "FAILED", "the scope reached FAILED instead of SUCCEEDED"
        return state

    _await(scope_now, lambda s: s == "SUCCEEDED", _SCOPE_READY_BUDGET_S, ctx, "the new scope")

    end = dt.datetime.now(dt.timezone.utc)
    query_id = nfm.start_query_workload_insights_top_contributors_data(
        scopeId=scope_id,
        startTime=end - dt.timedelta(hours=2),
        endTime=end,
        metricName="DATA_TRANSFERRED",
        destinationCategory="INTER_AZ",
    )["queryId"]
    assert _UUID.fullmatch(query_id), f"the data query id has {len(query_id)} characters and is not a UUID"

    def status() -> str:
        return nfm.get_query_status_workload_insights_top_contributors_data(
            scopeId=scope_id, queryId=query_id)["status"]

    def series() -> tuple[str, list]:
        out = nfm.get_query_results_workload_insights_top_contributors_data(
            scopeId=scope_id, queryId=query_id)
        return out["unit"], out["datapoints"]

    def settled() -> str:
        state = status()
        assert state not in ("FAILED", "CANCELED"), f"the data query ended {state!r}, not SUCCEEDED"
        return state

    _await(settled, lambda s: s == "SUCCEEDED", _QUERY_BUDGET_S, ctx, "the data query")
    unit, points = series()
    assert unit == "Bytes", f"a DATA_TRANSFERRED series reported unit {unit!r}, not 'Bytes'"
    for point in points:
        _assert_datapoint(point)

    nfm.stop_query_workload_insights_top_contributors_data(scopeId=scope_id, queryId=query_id)

    after = status()
    assert after == "SUCCEEDED", f"stopping the finished data query moved it to {after!r}"
    unit_after, points_after = series()
    assert (unit_after, points_after) == (unit, points), (
        f"the series changed across the stop: {(unit, points)!r} became {(unit_after, points_after)!r}"
    )

    nfm.delete_scope(scopeId=scope_id)
    gone = _await(lambda: _scope_status(nfm, scope_id), lambda s: s == "ABSENT",
                  _SCOPE_GONE_BUDGET_S, ctx, "the deleted scope")
    assert gone == "ABSENT", f"the deleted scope still reads {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
