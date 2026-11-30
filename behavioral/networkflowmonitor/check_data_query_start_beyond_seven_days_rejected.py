"""data-query-start-beyond-seven-days-rejected."""
from __future__ import annotations

import datetime as dt
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-query-start-beyond-seven-days-rejected"
GROUP = "query"
SERVICES = ["networkflowmonitor"]

# Provisioning a scope runs for minutes.
_PROVISION_WAIT_S = 1200.0
_TRAILER = re.compile(r" \(Service: [^)]*\)(?: \(SDK Attempt Count: \d+\))?$")


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data", "resource:account-singleton:networkflowmonitor-scope")
def run(ctx) -> None:
    """A workload insights data query may look back at most seven days: an hour-long query starting
    an hour inside that window runs to SUCCEEDED, and one starting an hour beyond it is refused."""
    nfm = ctx.client("networkflowmonitor")
    scope = nfm.create_scope(
        targets=[{
            "targetIdentifier": {"targetId": {"accountId": ctx.account}, "targetType": "ACCOUNT"},
            "region": ctx.region,
        }],
        tags={"sim2real": CHECK},
    )
    scope_id = scope["scopeId"]
    ctx.on_cleanup(lambda sid=scope_id: _drop_scope(ctx, nfm, sid))
    provisioned = _wait_for(ctx, lambda: nfm.get_scope(scopeId=scope_id)["status"],
                            lambda s: s != "IN_PROGRESS", _PROVISION_WAIT_S)
    assert provisioned == "SUCCEEDED", f"scope provisioning ended {provisioned!r}"

    now = dt.datetime.now(dt.timezone.utc)
    week, hour = dt.timedelta(days=7), dt.timedelta(hours=1)
    # Both windows span one hour, inside the service's limit on a query's range.
    inside = nfm.start_query_workload_insights_top_contributors_data(
        scopeId=scope_id, startTime=now - week + hour, endTime=now - week + 2 * hour,
        metricName="RETRANSMISSIONS", destinationCategory="INTRA_AZ",
    )["queryId"]
    outcome = _wait_for(
        ctx,
        lambda: nfm.get_query_status_workload_insights_top_contributors_data(
            scopeId=scope_id, queryId=inside)["status"],
        lambda s: s not in ("QUEUED", "RUNNING"), 300.0,
    )
    assert outcome == "SUCCEEDED", f"a query starting inside the seven-day window ended {outcome!r}"

    try:
        accepted = nfm.start_query_workload_insights_top_contributors_data(
            scopeId=scope_id, startTime=now - week - hour, endTime=now - week,
            metricName="RETRANSMISSIONS", destinationCategory="INTRA_AZ",
        )
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err["Code"], _TRAILER.sub("", err.get("Message", "")))
    else:
        raise AssertionError(f"a startTime beyond seven days was accepted as query {accepted.get('queryId')!r}")
    assert got == ("ValidationException", "StartTime cannot be more than 7 days in the past"), (
        f"a startTime beyond seven days answered {got!r}"
    )


def _wait_for(ctx, read, done, budget_s: float):
    """Read until ``done`` holds, bounded by ``budget_s`` and the time the check has left."""
    limit = min(budget_s, ctx.time_left() or budget_s)
    deadline = time.monotonic() + limit
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"still {value!r} after {limit:.0f} s")
        time.sleep(2)


def _drop_scope(ctx, nfm, scope_id: str) -> None:
    """Delete the scope after any provisioning settles, then wait for it to be gone."""
    for attempt in range(10):
        try:
            nfm.delete_scope(scopeId=scope_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 9:
                raise
            # Still provisioning: a delete is refused until the scope settles.
            _wait_for(ctx, lambda: nfm.get_scope(scopeId=scope_id)["status"],
                      lambda s: s != "IN_PROGRESS", 120.0)
    try:
        _wait_for(ctx, lambda: nfm.get_scope(scopeId=scope_id)["status"],
                  lambda s: s == "DEACTIVATED", 120.0)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
