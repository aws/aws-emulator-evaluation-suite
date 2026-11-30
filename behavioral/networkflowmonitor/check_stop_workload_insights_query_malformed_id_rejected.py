"""stop-workload-insights-query-malformed-id-rejected."""
from __future__ import annotations

import datetime as dt
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-workload-insights-query-malformed-id-rejected"
GROUP = "query"
SERVICES = ["networkflowmonitor"]

_SCOPE_READY_BUDGET_S = 900
_SCOPE_GONE_BUDGET_S = 300
_QUERY_BUDGET_S = 300
_NOT_A_UUID = "not-a-query-id"
_UUID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")


def _refused(call) -> tuple[str, str]:
    """(code, message) of the refusal; the message loses the per-request trailer AWS appends."""
    try:
        out = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "").partition(" (Service: ")[0]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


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


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data", "resource:account-singleton:networkflowmonitor-scope")
def run(ctx) -> None:
    """StopQueryWorkloadInsightsTopContributors refuses a query id that is not a UUID with a
    ValidationException naming it; the query started just before still runs to SUCCEEDED, and the
    same stop with that query's own UUID is accepted.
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
    assert _UUID.fullmatch(scope_id), f"CreateScope returned a {len(scope_id)}-character scope id that is not a UUID"

    def scope_settled() -> str:
        state = _scope_status(nfm, scope_id)
        assert state != "FAILED", "the new scope failed to provision"
        return state

    _await(scope_settled, lambda s: s == "SUCCEEDED", _SCOPE_READY_BUDGET_S, ctx, "the new scope")

    end = dt.datetime.now(dt.timezone.utc)
    query_id = nfm.start_query_workload_insights_top_contributors(
        scopeId=scope_id,
        startTime=end - dt.timedelta(minutes=30),
        endTime=end,
        metricName="RETRANSMISSIONS",
        destinationCategory="INTRA_AZ",
    )["queryId"]
    assert _UUID.fullmatch(query_id), f"the started query has a {len(query_id)}-character id that is not a UUID"

    # The refused stop goes out at once, while the real query may still be running.
    got = _refused(lambda: nfm.stop_query_workload_insights_top_contributors(
        scopeId=scope_id, queryId=_NOT_A_UUID))
    assert got == ("ValidationException", f"String [{{{_NOT_A_UUID}}}] is not a valid UUID"), (
        f"stopping with a non-UUID query id gave {got!r}"
    )

    def query_state() -> str:
        state = nfm.get_query_status_workload_insights_top_contributors(
            scopeId=scope_id, queryId=query_id)["status"]
        assert state not in ("FAILED", "CANCELED"), f"after the refused stop the real query ended {state!r}"
        return state

    _await(query_state, lambda s: s == "SUCCEEDED", _QUERY_BUDGET_S, ctx, "the real query")

    # The legal neighbour: the same call with the query's own UUID is accepted.
    nfm.stop_query_workload_insights_top_contributors(scopeId=scope_id, queryId=query_id)
    final = nfm.get_query_status_workload_insights_top_contributors(
        scopeId=scope_id, queryId=query_id)["status"]
    assert final == "SUCCEEDED", f"stopping the finished query moved it to {final!r}"

    nfm.delete_scope(scopeId=scope_id)
    gone = _await(lambda: _scope_status(nfm, scope_id), lambda s: s == "ABSENT",
                  _SCOPE_GONE_BUDGET_S, ctx, "the deleted scope")
    assert gone == "ABSENT", f"the deleted scope still reads {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
