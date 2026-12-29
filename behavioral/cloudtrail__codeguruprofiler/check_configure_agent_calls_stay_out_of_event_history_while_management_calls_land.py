"""configure-agent-calls-stay-out-of-event-history-while-management-calls-land."""

from __future__ import annotations

import datetime
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configure-agent-calls-stay-out-of-event-history-while-management-calls-land"
GROUP = "management-events"
SERVICES = ["cloudtrail", "codeguruprofiler"]

# CloudTrail delivers to event history in about 5 minutes on average, with no documented bound.
_DELIVERY_BUDGET_S = 900.0
_SOURCE = "codeguru-profiler.amazonaws.com"
_BARRIER = ("CreateProfilingGroup", "UpdateProfilingGroup", "DeleteProfilingGroup")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _mentioning(ct, group: str, since: datetime.datetime) -> list[dict]:
    """Delivered CodeGuru Profiler events whose record names ``group`` anywhere."""
    out = []
    try:
        pages = ct.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": "EventSource", "AttributeValue": _SOURCE}],
            StartTime=since,
        )
        for page in pages:
            for event in page.get("Events", []):
                record = json.loads(event["CloudTrailEvent"])
                if group in json.dumps(record):
                    out.append(record)
    except ClientError as exc:
        # LookupEvents allows two calls a second per account; a throttled read is no answer yet.
        if exc.response["Error"]["Code"] != "ThrottlingException":
            raise
    return out


@tags("axis:negative-delivery", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ConfigureAgent is an agent data-plane call that event history does not record by default,
    while the management calls made around it on the same group are recorded.

    Reference: https://docs.aws.amazon.com/codeguru/latest/profiler-ug/cloudtrail.html
    """
    cgp, ct = ctx.client("codeguruprofiler"), ctx.client("cloudtrail")
    group = ctx.unique_name("sim2real-xsvc-cgp-")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    cgp.create_profiling_group(
        profilingGroupName=group, clientToken=str(uuid.uuid4()), tags={"sim2real": CHECK}
    )
    ctx.on_cleanup(
        _teardown(lambda: cgp.delete_profiling_group(profilingGroupName=group),
                  "ResourceNotFoundException")
    )
    before = cgp.configure_agent(profilingGroupName=group)["configuration"]
    assert before["shouldProfile"] is True, f"a new group told the agent {before!r}"
    cgp.update_profiling_group(
        profilingGroupName=group, agentOrchestrationConfig={"profilingEnabled": False}
    )
    after = cgp.configure_agent(profilingGroupName=group)["configuration"]
    assert after["shouldProfile"] is False, f"a disabled group told the agent {after!r}"
    # Issued after both agent calls: its record arriving is the barrier for theirs.
    cgp.delete_profiling_group(profilingGroupName=group)

    left = ctx.time_left()
    budget_s = _DELIVERY_BUDGET_S if left is None else max(30.0, min(_DELIVERY_BUDGET_S, left - 90))
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        records = _mentioning(ct, group, since)
        names = {r["eventName"] for r in records}
        if set(_BARRIER) <= names:
            break
        assert time.monotonic() < deadline, (
            f"within {budget_s:.0f} s event history held only {sorted(names)} for the group"
        )
        time.sleep(delay)
        delay = min(delay * 2, 30.0)

    agent = [r for r in records if r["eventName"] == "ConfigureAgent"]
    assert agent == [], (
        f"event history recorded {len(agent)} ConfigureAgent event(s) of type "
        f"{sorted({r.get('eventCategory') for r in agent})!r}"
    )
    for record in records:
        assert record["eventSource"] == _SOURCE, f"source {record['eventSource']!r}"
        assert record["eventCategory"] == "Management", (
            f"{record['eventName']} category {record['eventCategory']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
