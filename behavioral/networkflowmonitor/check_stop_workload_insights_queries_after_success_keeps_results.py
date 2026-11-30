"""stop-workload-insights-queries-after-success-keeps-results."""
from __future__ import annotations

import datetime as dt
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-workload-insights-queries-after-success-keeps-results"
GROUP = "query"
SERVICES = ["networkflowmonitor"]

# A new scope takes minutes to reach SUCCEEDED; the query waits are much shorter.
_SCOPE_BUDGET_S = 1200
_QUERY_BUDGET_S = 300
_TERMINAL = ("SUCCEEDED", "FAILED", "CANCELED")
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _bounded(budget_s: float, ctx) -> float:
    """The wait's deadline: its own budget, held under what the runner has left."""
    left = ctx.time_left()
    return time.monotonic() + (budget_s if left is None else min(budget_s, max(left - 30, 1)))


def _wait_for(read, done, budget_s: float, ctx, what: str):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` when the deadline passes."""
    deadline = _bounded(budget_s, ctx)
    pause = 2.0
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle; last value {value!r}")
        time.sleep(pause)
        # Back off so a scope that takes minutes costs a few dozen reads, not hundreds.
        pause = min(pause * 1.5, 20.0)
        value = read()
    return value


def _own_scope(ctx, nfm) -> str:
    """A scope over this account in this Region, deleted at the end once AWS reports it gone."""
    made = nfm.create_scope(
        targets=[
            {
                "targetIdentifier": {"targetId": {"accountId": ctx.account}, "targetType": "ACCOUNT"},
                "region": ctx.region,
            }
        ],
        tags={"sim2real": CHECK},
    )
    scope_id = made["scopeId"]
    assert _UUID.match(scope_id), f"CreateScope returned scopeId {scope_id!r}, not a UUID"

    def _drop() -> None:
        try:
            nfm.delete_scope(scopeId=scope_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        deadline = _bounded(_SCOPE_BUDGET_S, ctx)
        while True:
            try:
                nfm.get_scope(scopeId=scope_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if time.monotonic() > deadline:
                raise AssertionError("the scope was still readable after its delete")
            time.sleep(2)

    ctx.on_cleanup(_drop)
    status = _wait_for(
        lambda: nfm.get_scope(scopeId=scope_id)["status"],
        lambda s: s in ("SUCCEEDED", "FAILED"),
        _SCOPE_BUDGET_S,
        ctx,
        "the new scope",
    )
    assert status == "SUCCEEDED", f"the new scope ended {status!r}, expected SUCCEEDED"
    return scope_id


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data",
      "resource:account-singleton:networkflowmonitor-scope")
def run(ctx) -> None:
    """Stopping a workload insights query, or a data query, that already SUCCEEDED is accepted,
    leaves its status SUCCEEDED and its results still readable, while the results of a query id
    never started are refused with ResourceNotFoundException.
    """
    nfm = ctx.client("networkflowmonitor")
    scope_id = _own_scope(ctx, nfm)
    now = dt.datetime.now(dt.timezone.utc)
    window = {"startTime": now - dt.timedelta(hours=2), "endTime": now}

    surfaces = [
        (
            "top contributors",
            nfm.start_query_workload_insights_top_contributors,
            nfm.get_query_status_workload_insights_top_contributors,
            nfm.get_query_results_workload_insights_top_contributors,
            nfm.stop_query_workload_insights_top_contributors,
            "topContributors",
        ),
        (
            "top contributors data",
            nfm.start_query_workload_insights_top_contributors_data,
            nfm.get_query_status_workload_insights_top_contributors_data,
            nfm.get_query_results_workload_insights_top_contributors_data,
            nfm.stop_query_workload_insights_top_contributors_data,
            "datapoints",
        ),
    ]
    for label, start, status, results, stop, field in surfaces:
        query_id = start(
            scopeId=scope_id, metricName="DATA_TRANSFERRED", destinationCategory="INTRA_AZ", **window
        )["queryId"]
        assert _UUID.match(query_id), f"the {label} query returned queryId {query_id!r}, not a UUID"
        ended = _wait_for(
            lambda q=query_id, s=status: s(scopeId=scope_id, queryId=q)["status"],
            lambda s: s in _TERMINAL,
            _QUERY_BUDGET_S,
            ctx,
            f"the {label} query",
        )
        assert ended == "SUCCEEDED", f"the {label} query ended {ended!r}, expected SUCCEEDED"
        before = results(scopeId=scope_id, queryId=query_id)
        before.pop("ResponseMetadata", None)
        assert isinstance(before.get(field), list), f"{label} results carried no {field} list: {before!r}"
        if field == "datapoints":
            # A fresh scope has no flow data, so the rows may be empty; the unit is always set.
            assert isinstance(before.get("unit"), str) and before["unit"], (
                f"{label} results carried no unit: {before!r}"
            )

        stop(scopeId=scope_id, queryId=query_id)

        after_stop = status(scopeId=scope_id, queryId=query_id)["status"]
        assert after_stop == "SUCCEEDED", (
            f"stopping the finished {label} query moved its status to {after_stop!r}, expected SUCCEEDED"
        )
        after = results(scopeId=scope_id, queryId=query_id)
        after.pop("ResponseMetadata", None)
        assert isinstance(after.get(field), list), (
            f"{label} results after the stop carried no {field} list: {after!r}"
        )
        if field == "datapoints":
            assert after.get("unit") == before["unit"], (
                f"{label} results unit moved across the stop: {before['unit']!r} then {after.get('unit')!r}"
            )

        # A query id that was never started is refused as not found.
        unknown = str(uuid.uuid4())
        try:
            results(scopeId=scope_id, queryId=unknown)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            assert code == "ResourceNotFoundException", (
                f"{label} results for a query id never started answered {code!r}, expected ResourceNotFoundException"
            )
            # The text before the per-request "(Service: ..., Request ID: ...)" suffix is fixed.
            message = exc.response["Error"].get("Message", "").split(" (Service: ", 1)[0]
            assert message == f"There's no query with id {{{unknown}}}", (
                f"{label} not-found message was {message!r}"
            )
        else:
            raise AssertionError(f"{label} results for a query id never started were readable")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
