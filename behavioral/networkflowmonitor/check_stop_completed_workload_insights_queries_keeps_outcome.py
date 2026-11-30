"""stop-completed-workload-insights-queries-keeps-outcome."""
from __future__ import annotations

import datetime as dt
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-completed-workload-insights-queries-keeps-outcome"
GROUP = "query"
SERVICES = ["networkflowmonitor"]

_TERMINAL = ("SUCCEEDED", "FAILED", "CANCELED")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data",
      "resource:account-singleton:networkflowmonitor-scope")
def run(ctx) -> None:
    """Stopping a finished workload insights query (top contributors and its data) is accepted with
    an empty body, and the query keeps SUCCEEDED with its result set, empty in a scope no agent
    reports to, served unchanged."""
    nfm = ctx.client("networkflowmonitor")
    scope_id = _own_scope(ctx, nfm)

    now = dt.datetime.now(dt.timezone.utc)
    window = {"startTime": now - dt.timedelta(minutes=45), "endTime": now}

    contributors = nfm.start_query_workload_insights_top_contributors(
        scopeId=scope_id, metricName="RETRANSMISSIONS", destinationCategory="INTER_AZ", **window
    )["queryId"]
    assert _UUID.fullmatch(contributors), f"query id is not a lowercase UUID: {len(contributors)} chars"
    data = nfm.start_query_workload_insights_top_contributors_data(
        scopeId=scope_id, metricName="RETRANSMISSIONS", destinationCategory="INTER_AZ", **window
    )["queryId"]
    assert _UUID.fullmatch(data), f"data query id is not a lowercase UUID: {len(data)} chars"
    assert data != contributors, "the two queries were issued the same id"

    def contributors_status():
        return nfm.get_query_status_workload_insights_top_contributors(
            scopeId=scope_id, queryId=contributors
        )["status"]

    def data_status():
        return nfm.get_query_status_workload_insights_top_contributors_data(
            scopeId=scope_id, queryId=data
        )["status"]

    first = _wait_for(contributors_status, lambda s: s in _TERMINAL, timeout_s=600.0)
    assert first == "SUCCEEDED", f"top contributors query ended {first!r}, expected 'SUCCEEDED'"
    first_data = _wait_for(data_status, lambda s: s in _TERMINAL, timeout_s=600.0)
    assert first_data == "SUCCEEDED", f"top contributors data query ended {first_data!r}, expected 'SUCCEEDED'"

    before = nfm.get_query_results_workload_insights_top_contributors(scopeId=scope_id, queryId=contributors)
    before_data = nfm.get_query_results_workload_insights_top_contributors_data(scopeId=scope_id, queryId=data)
    assert before["topContributors"] == [], f"a scope with no agent served rows: {before['topContributors']!r}"
    assert before_data["datapoints"] == [], f"a scope with no agent served data points: {before_data['datapoints']!r}"

    stopped = nfm.stop_query_workload_insights_top_contributors(scopeId=scope_id, queryId=contributors)
    stopped.pop("ResponseMetadata", None)
    assert stopped == {}, f"stop answered a body: {stopped!r}"
    stopped_data = nfm.stop_query_workload_insights_top_contributors_data(scopeId=scope_id, queryId=data)
    stopped_data.pop("ResponseMetadata", None)
    assert stopped_data == {}, f"data stop answered a body: {stopped_data!r}"

    # A finished query is not rewritten to CANCELED by a late stop.
    after = contributors_status()
    assert after == "SUCCEEDED", f"top contributors query read {after!r} after the stop, expected 'SUCCEEDED'"
    after_data = data_status()
    assert after_data == "SUCCEEDED", f"top contributors data query read {after_data!r} after the stop, expected 'SUCCEEDED'"

    again = nfm.get_query_results_workload_insights_top_contributors(scopeId=scope_id, queryId=contributors)
    assert again["topContributors"] == before["topContributors"], (
        f"top contributors changed across the stop: {before['topContributors']!r} -> {again['topContributors']!r}"
    )
    again_data = nfm.get_query_results_workload_insights_top_contributors_data(scopeId=scope_id, queryId=data)
    assert (again_data["unit"], again_data["datapoints"]) == (before_data["unit"], before_data["datapoints"]), (
        f"data results changed across the stop: {before_data['unit']!r}/{before_data['datapoints']!r} -> "
        f"{again_data['unit']!r}/{again_data['datapoints']!r}"
    )


def _own_scope(ctx, nfm) -> str:
    """Create this account's scope for the run Region and wait for it to finish provisioning."""
    target = {
        "targetIdentifier": {"targetId": {"accountId": ctx.account}, "targetType": "ACCOUNT"},
        "region": ctx.region,
    }
    scope_id = nfm.create_scope(targets=[target], tags={"sim2real": CHECK})["scopeId"]
    ctx.on_cleanup(lambda sid=scope_id: _remove_scope(nfm, sid))
    assert _UUID.fullmatch(scope_id), f"scope id is not a lowercase UUID: {len(scope_id)} chars"
    status = _wait_for(lambda: nfm.get_scope(scopeId=scope_id)["status"],
                       lambda s: s in ("SUCCEEDED", "FAILED"), timeout_s=1200.0)
    assert status == "SUCCEEDED", f"scope provisioning ended {status!r}, expected 'SUCCEEDED'"
    return scope_id


def _remove_scope(nfm, scope_id: str, timeout_s: float = 900.0) -> None:
    """Delete the scope and wait until GetScope no longer finds it."""
    try:
        nfm.delete_scope(scopeId=scope_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            nfm.get_scope(scopeId=scope_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"scope still readable {timeout_s}s after DeleteScope")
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
