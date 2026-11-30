"""data-query-zero-width-window-results-rejected."""
from __future__ import annotations

import datetime as dt
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-query-zero-width-window-results-rejected"
GROUP = "query"
SERVICES = ["networkflowmonitor"]

# A new scope stays IN_PROGRESS for several minutes before it can be queried.
_SCOPE_WAIT_S = 900
_QUERY_WAIT_S = 300
_TERMINAL = ("SUCCEEDED", "FAILED", "CANCELED")
_SDK_TAIL = re.compile(r" \(Service: \w+, Status Code: \d+, Request ID: [\w-]+\)( \(SDK Attempt Count: \d+\))?$")


def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


def _bare(message: str) -> str:
    """The service's own message text, without the per-request service and request-id trailer."""
    return _SDK_TAIL.sub("", message or "")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], _bare(exc.response["Error"].get("Message", ""))
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _poll(read, done, budget_s: float, what: str):
    """Read until ``done(value)``; fail naming the last value when ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {value!r} after {budget_s:.0f}s")
        time.sleep(2)
        value = read()
    return value


def _drop_scope(nfm, scope_id: str, budget_s: float) -> None:
    """Delete the scope once it has left IN_PROGRESS, then wait until it is no longer readable."""

    def status():
        try:
            return nfm.get_scope(scopeId=scope_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return "GONE"
            raise

    if _poll(status, lambda s: s != "IN_PROGRESS", budget_s, "scope before delete") == "GONE":
        return
    try:
        nfm.delete_scope(scopeId=scope_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _poll(status, lambda s: s in ("GONE", "DEACTIVATED"), 120, "scope after delete")


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data", "resource:account-singleton:networkflowmonitor-scope")
def run(ctx) -> None:
    """A workload-insights data query whose start equals its end is accepted and completes, yet its
    results are refused with ValidationException, while a one-hour window's results are served.
    """
    nfm = ctx.client("networkflowmonitor")
    target = {
        "targetIdentifier": {"targetId": {"accountId": ctx.account}, "targetType": "ACCOUNT"},
        "region": ctx.region,
    }
    made = nfm.create_scope(targets=[target], tags={"sim2real": CHECK})
    scope_id = made["scopeId"]
    ctx.on_cleanup(lambda sid=scope_id: _drop_scope(nfm, sid, _SCOPE_WAIT_S))

    ready_budget = min(_SCOPE_WAIT_S, _wait_budget(ctx, 120))
    scope_status = _poll(
        lambda: nfm.get_scope(scopeId=scope_id)["status"],
        lambda s: s != "IN_PROGRESS",
        ready_budget,
        "new scope",
    )
    assert scope_status == "SUCCEEDED", f"the new scope settled at {scope_status!r}, not SUCCEEDED"

    def start(begin, end) -> str:
        return nfm.start_query_workload_insights_top_contributors_data(
            scopeId=scope_id,
            startTime=begin,
            endTime=end,
            metricName="DATA_TRANSFERRED",
            destinationCategory="UNCLASSIFIED",
        )["queryId"]

    def finish(query_id: str) -> str:
        return _poll(
            lambda: nfm.get_query_status_workload_insights_top_contributors_data(
                scopeId=scope_id, queryId=query_id
            )["status"],
            lambda s: s in _TERMINAL,
            min(_QUERY_WAIT_S, _wait_budget(ctx, 60)),
            f"query {query_id}",
        )

    instant = dt.datetime.now(dt.timezone.utc).replace(microsecond=0) - dt.timedelta(hours=1)

    # Control: an hour-long window ending at the instant completes and its results are served.
    control_id = start(instant - dt.timedelta(hours=1), instant)
    control_status = finish(control_id)
    assert control_status == "SUCCEEDED", f"the one-hour query ended {control_status!r}"
    served = nfm.get_query_results_workload_insights_top_contributors_data(
        scopeId=scope_id, queryId=control_id
    )
    assert isinstance(served.get("unit"), str) and served["unit"], f"the results carried no metric unit: {served!r}"
    assert isinstance(served["datapoints"], list), f"datapoints was {served['datapoints']!r}"

    # The same call with only the width changed: the window collapsed to that one instant.
    empty_id = start(instant, instant)
    assert empty_id and empty_id != control_id, (
        f"the zero-width query id {empty_id!r} is missing or repeats the control's"
    )
    empty_status = finish(empty_id)
    assert empty_status == "SUCCEEDED", f"the zero-width query ended {empty_status!r}"

    got = _refusal(
        lambda: nfm.get_query_results_workload_insights_top_contributors_data(
            scopeId=scope_id, queryId=empty_id
        )
    )
    assert got == (
        "ValidationException",
        "The parameter StartTime must not equal parameter EndTime. "
        "StartTime must be at least 15 minutes before the current time.",
    ), f"results of a zero-width window answered {got!r}"

    # The refusal is specific to that query: the control's results are still served afterwards.
    again = nfm.get_query_results_workload_insights_top_contributors_data(
        scopeId=scope_id, queryId=control_id
    )
    assert again["unit"] == served["unit"], (
        f"the control's results changed unit from {served['unit']!r} to {again['unit']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
