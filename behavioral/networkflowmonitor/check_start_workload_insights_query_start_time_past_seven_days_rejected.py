"""start-workload-insights-query-start-time-past-seven-days-rejected."""
from __future__ import annotations

import datetime as dt
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-workload-insights-query-start-time-past-seven-days-rejected"
GROUP = "validation"
SERVICES = ["networkflowmonitor"]

# A new scope takes minutes to reach SUCCEEDED; the query waits are much shorter.
_SCOPE_BUDGET_S = 1200
_QUERY_BUDGET_S = 300
_TERMINAL = ("SUCCEEDED", "FAILED", "CANCELED")
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
# The message ends in a per-request "(Service: ..., Request ID: ...)" trailer that varies per call.
_TRAILER = re.compile(r"\s*\(Service: [^)]*\)(\s*\(SDK Attempt Count: \d+\))?$")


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message without its request trailer) ``fn`` is refused with; success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], _TRAILER.sub("", err.get("Message", ""))
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control",
      "resource:account-singleton:networkflowmonitor-scope")
def run(ctx) -> None:
    """A workload insights query whose startTime lies more than 7 days in the past is refused with
    ValidationException, while a startTime just inside the 7 days starts a query that SUCCEEDS.
    """
    nfm = ctx.client("networkflowmonitor")
    scope_id = _own_scope(ctx, nfm)
    now = dt.datetime.now(dt.timezone.utc)
    query = {"scopeId": scope_id, "metricName": "RETRANSMISSIONS", "destinationCategory": "INTER_AZ"}

    hour = dt.timedelta(hours=1)
    too_old = now - dt.timedelta(days=7) - hour
    got = _refusal(
        lambda: nfm.start_query_workload_insights_top_contributors(
            startTime=too_old, endTime=too_old + hour, **query
        )
    )
    assert got == ("ValidationException", "StartTime cannot be more than 7 days in the past"), (
        f"a startTime 7 days and 1 hour back was answered {got!r}"
    )

    # The legal neighbour: the same one-hour window, starting one hour inside the 7 days.
    inside = now - dt.timedelta(days=7) + hour
    query_id = nfm.start_query_workload_insights_top_contributors(
        startTime=inside, endTime=inside + hour, **query
    )["queryId"]
    assert _UUID.match(query_id), f"the query inside the 7 days returned queryId {query_id!r}, not a UUID"
    ended = _wait_for(
        lambda: nfm.get_query_status_workload_insights_top_contributors(
            scopeId=scope_id, queryId=query_id
        )["status"],
        lambda s: s in _TERMINAL,
        _QUERY_BUDGET_S,
        ctx,
        "the query inside the 7 days",
    )
    assert ended == "SUCCEEDED", f"the query inside the 7 days ended {ended!r}, expected SUCCEEDED"
    answer = nfm.get_query_results_workload_insights_top_contributors(scopeId=scope_id, queryId=query_id)
    assert "topContributors" in answer, f"the query inside the 7 days returned no topContributors: {answer!r}"
    for row in answer["topContributors"]:
        assert re.fullmatch(r"[0-9]{12}", str(row.get("accountId", ""))), f"row without a 12-digit accountId: {row!r}"
        assert isinstance(row.get("value"), int), f"row without an integer value: {row!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
