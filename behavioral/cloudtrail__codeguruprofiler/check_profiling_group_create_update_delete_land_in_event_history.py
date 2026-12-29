"""profiling-group-create-update-delete-land-in-event-history."""

from __future__ import annotations

import datetime
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "profiling-group-create-update-delete-land-in-event-history"
GROUP = "management-events"
SERVICES = ["cloudtrail", "codeguruprofiler"]

# CloudTrail delivers to event history in about 5 minutes on average, with no documented bound.
_DELIVERY_BUDGET_S = 900.0
_SOURCE = "codeguru-profiler.amazonaws.com"
_WRITES = ("CreateProfilingGroup", "UpdateProfilingGroup", "DeleteProfilingGroup")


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


def _group_events(ct, group: str, since: datetime.datetime) -> list[dict]:
    """Every delivered CodeGuru Profiler event whose request named ``group``."""
    found = []
    try:
        pages = ct.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": "EventSource", "AttributeValue": _SOURCE}],
            StartTime=since,
        )
        for page in pages:
            for event in page.get("Events", []):
                record = json.loads(event["CloudTrailEvent"])
                params = record.get("requestParameters") or {}
                if params.get("profilingGroupName") == group:
                    found.append(record)
    except ClientError as exc:
        # LookupEvents allows two calls a second per account; a throttled read is no answer yet.
        if exc.response["Error"]["Code"] != "ThrottlingException":
            raise
    return found


def _await_events(ctx, ct, group, since, names) -> dict[str, dict]:
    """``{eventName: record}`` once every name in ``names`` is delivered for ``group``."""
    left = ctx.time_left()
    budget_s = _DELIVERY_BUDGET_S if left is None else max(30.0, min(_DELIVERY_BUDGET_S, left - 90))
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        by_name = {r["eventName"]: r for r in _group_events(ct, group, since)}
        if set(names) <= set(by_name):
            return by_name
        assert time.monotonic() < deadline, (
            f"within {budget_s:.0f} s event history held only {sorted(by_name)} for the group, "
            f"expected {sorted(names)}"
        )
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Creating, updating and deleting a profiling group each lands in CloudTrail event history as a
    write management event naming the group, with the request members the caller sent.

    Reference: https://docs.aws.amazon.com/codeguru/latest/profiler-ug/cloudtrail.html
    """
    cgp, ct = ctx.client("codeguruprofiler"), ctx.client("cloudtrail")
    group = ctx.unique_name("sim2real-xsvc-cgp-")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    cgp.create_profiling_group(
        profilingGroupName=group,
        computePlatform="Default",
        clientToken=str(uuid.uuid4()),
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        _teardown(lambda: cgp.delete_profiling_group(profilingGroupName=group),
                  "ResourceNotFoundException")
    )
    cgp.update_profiling_group(
        profilingGroupName=group, agentOrchestrationConfig={"profilingEnabled": False}
    )
    stored = cgp.describe_profiling_group(profilingGroupName=group)["profilingGroup"]
    assert stored["agentOrchestrationConfig"] == {"profilingEnabled": False}, (
        f"the update did not take: {stored['agentOrchestrationConfig']!r}"
    )
    cgp.delete_profiling_group(profilingGroupName=group)

    events = _await_events(ctx, ct, group, since, _WRITES)
    for name in _WRITES:
        record = events[name]
        assert record["eventSource"] == _SOURCE, f"{name} source {record['eventSource']!r}"
        assert record["readOnly"] is False, f"{name} readOnly {record['readOnly']!r}"
        assert record["eventType"] == "AwsApiCall", f"{name} eventType {record['eventType']!r}"
        assert record["eventCategory"] == "Management", (
            f"{name} eventCategory {record['eventCategory']!r}"
        )
        assert "errorCode" not in record, f"{name} recorded error {record.get('errorCode')!r}"
        assert record["recipientAccountId"] == ctx.account, (
            f"{name} recorded for another account (shape {len(record['recipientAccountId'])} digits)"
        )
        assert record["awsRegion"] == ctx.region, f"{name} region {record['awsRegion']!r}"
    created = events["CreateProfilingGroup"]["requestParameters"]
    assert created.get("computePlatform") == "Default", f"create recorded {sorted(created)!r}"
    updated = events["UpdateProfilingGroup"]["requestParameters"]
    assert updated.get("agentOrchestrationConfig") == {"profilingEnabled": False}, (
        f"update recorded {updated!r}"
    )

    try:
        cgp.describe_profiling_group(profilingGroupName=group)
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    else:
        raise AssertionError("the deleted profiling group still describes")
    assert code == "ResourceNotFoundException", f"describe after delete: {code!r}"
    expected = f"CodeGuru Profiler can\u2019t complete the operation because {group} was not found."
    assert message == expected, f"describe after delete said {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
