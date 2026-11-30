"""get-query-results-unissued-next-token-rejected."""
from __future__ import annotations

import re
import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "get-query-results-unissued-next-token-rejected"
GROUP = "query"
SERVICES = ["internetmonitor"]

# A continuation token GetQueryResults never handed out: well-formed base64, opaque content.
FORGED_TOKEN = "eyJvZmZzZXQiOjUwMCwicXVlcnkiOiJub3QtaXNzdWVkIn0="

# The query identifier StartQuery returns: a long, unpadded URL-safe base64 token.
QUERY_ID_RE = re.compile(r"[A-Za-z0-9_-]{64,}")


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


def _monitor_status(im, name):
    return im.get_monitor(MonitorName=name)["Status"]


def _poll(read, want, what, budget_s=120.0):
    """Read until ``read()`` returns ``want``; raise naming the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    seen = None
    while True:
        seen = read()
        if seen == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} stayed {seen!r}, expected {want!r}")
        time.sleep(2.0)


def _retire_monitor(im, name):
    """A monitor is deleted only once INACTIVE; deactivate it, wait, then delete it."""
    im.update_monitor(MonitorName=name, Status="INACTIVE")
    _poll(lambda: _monitor_status(im, name), "INACTIVE", f"monitor {name} status")
    im.delete_monitor(MonitorName=name)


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


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetQueryResults refuses a forged NextToken with ValidationException, while the same query
    read without a token, before and after the refusal, still answers its field schema.

    Reference: https://docs.aws.amazon.com/internet-monitor/latest/api/API_GetQueryResults.html
    """
    im = ctx.client("internetmonitor")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-imtok-")
    ctx.on_cleanup(lambda: _drop_monitor_log_groups(logs, name))
    im.create_monitor(
        MonitorName=name, TrafficPercentageToMonitor=50, Tags={"sim2real": CHECK}
    )
    ctx.on_cleanup(_teardown(lambda: _retire_monitor(im, name), "ResourceNotFoundException"))
    _poll(lambda: _monitor_status(im, name), "ACTIVE", f"monitor {name} status")

    # The query window is whole hours in the past.
    hour = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    query_id = im.start_query(
        MonitorName=name,
        StartTime=hour - timedelta(hours=3),
        EndTime=hour - timedelta(hours=1),
        QueryType="MEASUREMENTS",
    )["QueryId"]
    assert QUERY_ID_RE.fullmatch(query_id), (
        f"the started query's QueryId {query_id!r} is not a long URL-safe base64 token"
    )
    _poll(
        lambda: im.get_query_status(MonitorName=name, QueryId=query_id)["Status"],
        "SUCCEEDED",
        "query status",
    )

    first = im.get_query_results(MonitorName=name, QueryId=query_id, MaxResults=5)
    field_names = [f["Name"] for f in first["Fields"]]
    assert "timestamp" in field_names and "availability" in field_names, (
        f"a MEASUREMENTS query answered fields {field_names!r}; timestamp and availability expected"
    )

    code, message = _refusal(
        lambda: im.get_query_results(
            MonitorName=name, QueryId=query_id, MaxResults=5, NextToken=FORGED_TOKEN
        )
    )
    assert (code, message) == ("ValidationException", "Invalid next-token provided"), (
        f"an unissued NextToken drew {code!r} {message!r}"
    )

    again = im.get_query_results(MonitorName=name, QueryId=query_id, MaxResults=5)
    assert [f["Name"] for f in again["Fields"]] == field_names, (
        f"after the refusal the query answered fields {again['Fields']!r}, not {field_names!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
