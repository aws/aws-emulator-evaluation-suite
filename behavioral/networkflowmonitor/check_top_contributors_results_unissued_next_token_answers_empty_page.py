"""top-contributors-results-unissued-next-token-answers-empty-page."""
from __future__ import annotations

import datetime as dt
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "top-contributors-results-unissued-next-token-answers-empty-page"
GROUP = "query"
SERVICES = ["networkflowmonitor"]

_TERMINAL = ("SUCCEEDED", "FAILED", "CANCELED")
_FOREIGN_TOKEN = "sim2real-page-token-never-issued"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data",
      "resource:account-singleton:networkflowmonitor-scope")
def run(ctx) -> None:
    """Top contributors results, for a scope's workload insights and for a monitor no agent reports
    to, are an empty last page, and a nextToken they never issued is not refused: it answers the
    same empty page with no further token."""
    nfm = ctx.client("networkflowmonitor")
    scope_id, scope_arn = _own_scope(ctx, nfm)

    monitor = ctx.unique_name("sim2real-nfm-tok-")
    nfm.create_monitor(
        monitorName=monitor,
        localResources=[{"type": "AWS::Region", "identifier": ctx.region}],
        scopeArn=scope_arn,
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda name=monitor: _remove_monitor(nfm, name))
    state = _wait_for(lambda: nfm.get_monitor(monitorName=monitor)["monitorStatus"],
                      lambda s: s in ("ACTIVE", "ERROR"), timeout_s=600.0)
    assert state == "ACTIVE", f"monitor settled {state!r}, expected 'ACTIVE'"

    now = dt.datetime.now(dt.timezone.utc)
    window = {"startTime": now - dt.timedelta(minutes=50), "endTime": now}
    insights = nfm.start_query_workload_insights_top_contributors(
        scopeId=scope_id, metricName="DATA_TRANSFERRED", destinationCategory="UNCLASSIFIED", **window
    )["queryId"]
    assert _UUID.fullmatch(insights), f"query id is not a lowercase UUID: {len(insights)} chars"
    flows = nfm.start_query_monitor_top_contributors(
        monitorName=monitor, metricName="DATA_TRANSFERRED", destinationCategory="UNCLASSIFIED", **window
    )["queryId"]
    assert _UUID.fullmatch(flows), f"monitor query id is not a lowercase UUID: {len(flows)} chars"

    done = _wait_for(
        lambda: nfm.get_query_status_workload_insights_top_contributors(scopeId=scope_id, queryId=insights)["status"],
        lambda s: s in _TERMINAL, timeout_s=600.0)
    assert done == "SUCCEEDED", f"workload insights query ended {done!r}, expected 'SUCCEEDED'"
    done = _wait_for(
        lambda: nfm.get_query_status_monitor_top_contributors(monitorName=monitor, queryId=flows)["status"],
        lambda s: s in _TERMINAL, timeout_s=600.0)
    assert done == "SUCCEEDED", f"monitor query ended {done!r}, expected 'SUCCEEDED'"

    first = nfm.get_query_results_workload_insights_top_contributors(scopeId=scope_id, queryId=insights)
    assert first["topContributors"] == [], f"a scope with no agent data served rows: {first['topContributors']!r}"
    assert "nextToken" not in first, f"a scope with no agent data returned a further page: {first!r}"
    foreign = nfm.get_query_results_workload_insights_top_contributors(
        scopeId=scope_id, queryId=insights, nextToken=_FOREIGN_TOKEN)
    assert foreign["topContributors"] == [], f"unissued token page held rows: {foreign['topContributors']!r}"
    assert "nextToken" not in foreign, f"unissued token page carried a token onward: {foreign!r}"

    first = nfm.get_query_results_monitor_top_contributors(monitorName=monitor, queryId=flows)
    assert first["topContributors"] == [], f"a monitor with no agent data served rows: {first['topContributors']!r}"
    assert "nextToken" not in first, f"a monitor with no agent data returned a further page: {first!r}"
    foreign = nfm.get_query_results_monitor_top_contributors(
        monitorName=monitor, queryId=flows, nextToken=_FOREIGN_TOKEN)
    assert foreign["topContributors"] == [], f"unissued token page held rows: {foreign['topContributors']!r}"
    assert "nextToken" not in foreign, f"unissued token page carried a token onward: {foreign!r}"


def _own_scope(ctx, nfm) -> tuple:
    """Create this account's scope for the run Region and wait for it to finish provisioning."""
    target = {
        "targetIdentifier": {"targetId": {"accountId": ctx.account}, "targetType": "ACCOUNT"},
        "region": ctx.region,
    }
    made = nfm.create_scope(targets=[target], tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda sid=made["scopeId"]: _remove_scope(nfm, sid))
    assert _UUID.fullmatch(made["scopeId"]), f"scope id is not a lowercase UUID: {len(made['scopeId'])} chars"
    arn = re.compile(rf"arn:aws[a-z-]*:networkflowmonitor:{ctx.region}:{ctx.account}:scope/{made['scopeId']}")
    assert arn.fullmatch(made["scopeArn"]), "scope ARN does not name this Region, account and scope id"
    status = _wait_for(lambda: nfm.get_scope(scopeId=made["scopeId"])["status"],
                       lambda s: s in ("SUCCEEDED", "FAILED"), timeout_s=1200.0)
    assert status == "SUCCEEDED", f"scope provisioning ended {status!r}, expected 'SUCCEEDED'"
    return made["scopeId"], made["scopeArn"]


def _remove_monitor(nfm, name: str, timeout_s: float = 600.0) -> None:
    """Delete the monitor and wait until GetMonitor no longer finds it, so the scope can go."""
    try:
        nfm.delete_monitor(monitorName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait_gone(lambda: nfm.get_monitor(monitorName=name), timeout_s)


def _remove_scope(nfm, scope_id: str, timeout_s: float = 900.0) -> None:
    """Delete the scope and wait until GetScope no longer finds it."""
    try:
        nfm.delete_scope(scopeId=scope_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait_gone(lambda: nfm.get_scope(scopeId=scope_id), timeout_s)


def _wait_gone(read, timeout_s: float) -> None:
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"still readable {timeout_s}s after its delete")
        time.sleep(2)


def _wait_for(read, done, timeout_s: float):
    """Read until done(value) holds; raise with the last value when the deadline passes."""
    deadline = time.monotonic() + timeout_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"no terminal value within {timeout_s}s; last read {value!r}")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
