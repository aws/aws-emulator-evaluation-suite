"""start-workload-insights-query-limit-above-max-rejected."""
from __future__ import annotations

import datetime as dt
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-workload-insights-query-limit-above-max-rejected"
GROUP = "query"
SERVICES = ["networkflowmonitor"]

_SCOPE_READY_BUDGET_S = 900
_SCOPE_GONE_BUDGET_S = 300
_QUERY_BUDGET_S = 300
_MAX_LIMIT = 500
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


def _refusal_of(call) -> tuple[str, str]:
    """(code, message) of a refused call; an accepted one fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call answered {answer!r}")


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
    """StartQueryWorkloadInsightsTopContributors refuses a limit one above its maximum of 500 with a
    ValidationException, and the same query at exactly 500 is accepted and runs to SUCCEEDED.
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
    assert _UUID.fullmatch(scope_id), f"the new scope's id ({len(scope_id)} characters) is not a UUID"

    def scope_state() -> str:
        state = _scope_status(nfm, scope_id)
        assert state != "FAILED", "provisioning the new scope ended FAILED"
        return state

    _await(scope_state, lambda s: s == "SUCCEEDED", _SCOPE_READY_BUDGET_S, ctx, "the new scope")

    end = dt.datetime.now(dt.timezone.utc)
    query = {
        "scopeId": scope_id,
        "startTime": end - dt.timedelta(hours=1),
        "endTime": end,
        "metricName": "TIMEOUTS",
        "destinationCategory": "INTER_VPC",
    }

    got = _refusal_of(lambda: nfm.start_query_workload_insights_top_contributors(
        limit=_MAX_LIMIT + 1, **query))
    assert got == ("ValidationException", (
        f"1 validation error detected: Value '{_MAX_LIMIT + 1}' at 'limit' failed to satisfy "
        f"constraint: Member must have value less than or equal to {_MAX_LIMIT}"
    )), f"a limit of {_MAX_LIMIT + 1} gave {got!r}"

    query_id = nfm.start_query_workload_insights_top_contributors(limit=_MAX_LIMIT, **query)["queryId"]
    assert _UUID.fullmatch(query_id), f"the query at limit {_MAX_LIMIT} got a {len(query_id)}-character id, not a UUID"

    def query_state() -> str:
        state = nfm.get_query_status_workload_insights_top_contributors(
            scopeId=scope_id, queryId=query_id)["status"]
        assert state not in ("FAILED", "CANCELED"), f"the query at limit {_MAX_LIMIT} ended {state!r}"
        return state

    _await(query_state, lambda s: s == "SUCCEEDED", _QUERY_BUDGET_S, ctx, "the query at the maximum limit")

    nfm.delete_scope(scopeId=scope_id)
    gone = _await(lambda: _scope_status(nfm, scope_id), lambda s: s == "ABSENT",
                  _SCOPE_GONE_BUDGET_S, ctx, "the deleted scope")
    assert gone == "ABSENT", f"the deleted scope still reads {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
