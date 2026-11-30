"""monitor-query-results-after-monitor-delete-rejected."""
from __future__ import annotations

import datetime as dt
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "monitor-query-results-after-monitor-delete-rejected"
GROUP = "query"
SERVICES = ["networkflowmonitor"]

# A new scope stays IN_PROGRESS for several minutes before a monitor can use it.
_SCOPE_WAIT_S = 900
_MONITOR_WAIT_S = 300
_TERMINAL = ("SUCCEEDED", "FAILED", "CANCELED")
_TRAILER = re.compile(r" \(Service: \w+, Status Code: \d+, Request ID: [\w-]+\)( \(SDK Attempt Count: \d+\))?$")


def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


def _text(message: str) -> str:
    """The refusal text with the per-request service and request-id trailer cut off."""
    return _TRAILER.sub("", message or "")


def _refused(fn) -> tuple[str, str]:
    """(code, text) of the error ``fn`` raises; an accepted call is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], _text(exc.response["Error"].get("Message", ""))
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _until(read, done, budget_s: float, what: str):
    """Poll ``read`` until ``done`` holds, at most ``budget_s`` seconds."""
    deadline = time.monotonic() + budget_s
    seen = read()
    while not done(seen):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} was still {seen!r} after {budget_s:.0f}s")
        time.sleep(2)
        seen = read()
    return seen


def _scope_state(nfm, scope_id: str) -> str:
    try:
        return nfm.get_scope(scopeId=scope_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "ABSENT"
        raise


def _monitor_state(nfm, name: str) -> str:
    try:
        return nfm.get_monitor(monitorName=name)["monitorStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "ABSENT"
        raise


def _remove_scope(nfm, scope_id: str) -> None:
    """Delete the scope after it leaves IN_PROGRESS (a delete then is refused), and see it go."""
    if _until(lambda: _scope_state(nfm, scope_id), lambda s: s != "IN_PROGRESS", _SCOPE_WAIT_S, "scope") == "ABSENT":
        return
    try:
        nfm.delete_scope(scopeId=scope_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until(lambda: _scope_state(nfm, scope_id), lambda s: s in ("ABSENT", "DEACTIVATED"), 120, "deleted scope")


def _remove_monitor(nfm, name: str) -> None:
    """Delete the monitor and wait until it can no longer be read, so the scope can follow."""
    try:
        nfm.delete_monitor(monitorName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until(lambda: _monitor_state(nfm, name), lambda s: s == "ABSENT", 180, f"monitor {name}")


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data", "resource:account-singleton:networkflowmonitor-scope")
def run(ctx) -> None:
    """Results of a completed top-contributors query are served while its monitor exists; once the
    monitor is deleted the same read, and a new query on it, are refused with ValidationException.
    """
    nfm = ctx.client("networkflowmonitor")
    made = nfm.create_scope(
        targets=[{
            "targetIdentifier": {"targetId": {"accountId": ctx.account}, "targetType": "ACCOUNT"},
            "region": ctx.region,
        }],
        tags={"sim2real": CHECK},
    )
    scope_id, scope_arn = made["scopeId"], made["scopeArn"]
    ctx.on_cleanup(lambda sid=scope_id: _remove_scope(nfm, sid))

    settled = _until(
        lambda: _scope_state(nfm, scope_id),
        lambda s: s != "IN_PROGRESS",
        min(_SCOPE_WAIT_S, _wait_budget(ctx, 180)),
        "new scope",
    )
    assert settled == "SUCCEEDED", f"the scope settled at {settled!r} instead of SUCCEEDED"

    monitor = ctx.unique_name("sim2real-nfm-gone-")
    nfm.create_monitor(
        monitorName=monitor,
        localResources=[{"type": "AWS::Region", "identifier": ctx.region}],
        scopeArn=scope_arn,
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda name=monitor: _remove_monitor(nfm, name))
    active = _until(
        lambda: _monitor_state(nfm, monitor),
        lambda s: s not in ("PENDING",),
        min(_MONITOR_WAIT_S, _wait_budget(ctx, 120)),
        "new monitor",
    )
    assert active == "ACTIVE", f"the monitor settled at {active!r} instead of ACTIVE"

    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    window = {
        "startTime": now - dt.timedelta(hours=1),
        "endTime": now,
        "metricName": "DATA_TRANSFERRED",
        "destinationCategory": "UNCLASSIFIED",
    }
    query_id = nfm.start_query_monitor_top_contributors(monitorName=monitor, **window)["queryId"]
    ended = _until(
        lambda: nfm.get_query_status_monitor_top_contributors(monitorName=monitor, queryId=query_id)["status"],
        lambda s: s in _TERMINAL,
        min(_MONITOR_WAIT_S, _wait_budget(ctx, 90)),
        f"query {query_id}",
    )
    assert ended == "SUCCEEDED", f"the query on the live monitor ended {ended!r}"

    # Control: the completed query's results are served while the monitor exists.
    served = nfm.get_query_results_monitor_top_contributors(monitorName=monitor, queryId=query_id)
    body = {key: value for key, value in served.items() if key != "ResponseMetadata"}
    assert set(body) <= {"unit", "topContributors", "nextToken"}, f"the results carried unmodeled members: {body!r}"
    rows = body.get("topContributors")
    assert isinstance(rows, list), f"results of the live monitor's query carried no topContributors list: {body!r}"
    stray = [row for row in rows if row.get("destinationCategory") != window["destinationCategory"]]
    assert not stray, f"rows outside the queried destination category were served: {stray!r}"
    assert rows or "nextToken" not in body, f"an empty page of results carried a continuation token: {body!r}"

    nfm.delete_monitor(monitorName=monitor)
    _until(lambda: _monitor_state(nfm, monitor), lambda s: s == "ABSENT", 180, f"monitor {monitor}")

    gone = ("ValidationException", "Specified monitor does not exist.")
    got = _refused(lambda: nfm.get_query_results_monitor_top_contributors(monitorName=monitor, queryId=query_id))
    assert got == gone, f"results of the deleted monitor's query answered {got!r}"

    restarted = _refused(lambda: nfm.start_query_monitor_top_contributors(monitorName=monitor, **window))
    assert restarted == gone, f"a new query on the deleted monitor answered {restarted!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
