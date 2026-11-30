"""get-query-results-query-of-other-monitor-rejected."""
from __future__ import annotations

import re
import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "get-query-results-query-of-other-monitor-rejected"
GROUP = "query"
SERVICES = ["internetmonitor"]

# StartQuery hands back the query's identifier as an opaque, unpadded URL-safe base64 token.
QUERY_ID_SHAPE = re.compile(r"[A-Za-z0-9_-]{64,}")


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, target, label, budget_s=120.0):
    """Poll ``read()`` until it equals ``target``; past the budget, raise with the last answer."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if value == target:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} is {value!r} after {budget_s:.0f}s, wanted {target!r}")
        time.sleep(2.0)


def _drop_monitor_log_groups(logs, monitor):
    """Delete the per-monitor log groups the service keeps after the monitor itself is gone."""
    pages = logs.get_paginator("describe_log_groups").paginate(
        logGroupNamePrefix=f"/aws/internet-monitor/{monitor}/"
    )
    for group in [g["logGroupName"] for page in pages for g in page["logGroups"]]:
        try:
            logs.delete_log_group(logGroupName=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise


def _new_monitor(ctx, im, prefix):
    """Create an empty monitor, register its removal, and return its name once ACTIVE."""
    logs = ctx.client("logs")
    name = ctx.unique_name(prefix)
    ctx.on_cleanup(lambda n=name: _drop_monitor_log_groups(logs, n))
    im.create_monitor(MonitorName=name, TrafficPercentageToMonitor=25, Tags={"sim2real": CHECK})

    def remove(n=name):
        im.update_monitor(MonitorName=n, Status="INACTIVE")
        _wait_for(lambda: im.get_monitor(MonitorName=n)["Status"], "INACTIVE", f"monitor {n}")
        im.delete_monitor(MonitorName=n)

    ctx.on_cleanup(_teardown(remove, "ResourceNotFoundException"))
    _wait_for(lambda: im.get_monitor(MonitorName=name)["Status"], "ACTIVE", f"monitor {name}")
    return name


def _refused(fn):
    """The ``(code, message)`` pair ``fn`` is refused with; an accepted call raises."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call answered {out!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A query id is scoped to the monitor that ran it: GetQueryResults names it under a second
    monitor of the same account and is refused, while the owning monitor still serves its results.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch-IM-view-cw-tools-cwim-query.html
    """
    im = ctx.client("internetmonitor")
    owner = _new_monitor(ctx, im, "sim2real-imown-")
    other = _new_monitor(ctx, im, "sim2real-imoth-")

    top = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    query_id = im.start_query(
        MonitorName=owner,
        StartTime=top - timedelta(hours=2),
        EndTime=top - timedelta(hours=1),
        QueryType="MEASUREMENTS",
    )["QueryId"]
    assert QUERY_ID_SHAPE.fullmatch(query_id), (
        f"StartQuery answered QueryId {query_id!r}, not an opaque URL-safe base64 token"
    )
    _wait_for(
        lambda: im.get_query_status(MonitorName=owner, QueryId=query_id)["Status"],
        "SUCCEEDED",
        "status of the owning monitor's query",
    )

    served = im.get_query_results(MonitorName=owner, QueryId=query_id)
    names = [f["Name"] for f in served["Fields"]]
    assert "rtt_p50" in names and "bytes_in" in names, (
        f"the owning monitor answered fields {names!r}; rtt_p50 and bytes_in expected"
    )

    got = _refused(lambda: im.get_query_results(MonitorName=other, QueryId=query_id))
    assert got == ("ValidationException", "Invalid query ID provided"), (
        f"reading the query under the other monitor drew {got!r}"
    )

    again = im.get_query_results(MonitorName=owner, QueryId=query_id)
    assert [f["Name"] for f in again["Fields"]] == names, (
        f"after the refusal the owning monitor answered {again['Fields']!r}, not fields {names!r}"
    )
    assert im.get_monitor(MonitorName=other)["Status"] == "ACTIVE", (
        "the second monitor left ACTIVE after the refused read"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
