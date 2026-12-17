"""snapshot-group-job-withholds-a-thing-added-later-while-a-continuous-twin-reaches-it."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "snapshot-group-job-withholds-a-thing-added-later-while-a-continuous-twin-reaches-it"
GROUP = "jobs"
SERVICES = ["iot"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _jobs_of(iot, thing: str) -> dict:
    """``{jobId: status}`` for every execution ListJobExecutionsForThing reports for ``thing``."""
    found = {}
    for page in iot.get_paginator("list_job_executions_for_thing").paginate(thingName=thing):
        for summary in page["executionSummaries"]:
            found[summary["jobId"]] = summary["jobExecutionSummary"]["status"]
    return found


def _latency(observe, *, budget_s: float = 180.0, poll_s: float = 2.0):
    """``(seconds, result)`` until ``observe()`` first returns something truthy."""
    start = time.monotonic()
    while True:
        result = observe()
        if result:
            return time.monotonic() - start, result
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"the continuous job reached no new thing in {budget_s}s")
        time.sleep(poll_s)


def _absent_for(observe, latency_s: float, *, factor: float = 3.0, floor_s: float = 10.0,
                poll_s: float = 2.0) -> list:
    """Everything ``observe()`` returned over ``max(floor_s, factor * latency_s)`` seconds."""
    window = max(floor_s, factor * latency_s)
    deadline = time.monotonic() + window
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(poll_s)


def _new_thing(ctx, iot, prefix: str) -> tuple[str, str]:
    name = ctx.unique_name(prefix)
    arn = iot.create_thing(thingName=name)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=name), "ResourceNotFoundException"))
    return name, arn


def _new_job(ctx, iot, group_arn: str, selection: str) -> str:
    job_id = ctx.unique_name(f"sim2real-{selection.lower()}-")
    iot.create_job(
        jobId=job_id,
        targets=[group_arn],
        document=json.dumps({"operation": "rotate-log", "selection": selection}),
        targetSelection=selection,
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _teardown(lambda: iot.delete_job(jobId=job_id, force=True), "ResourceNotFoundException")
    )
    return job_id


@tags(
    "axis:negative-delivery", "cap:c4", "concern:negative-classes", "plane:control",
)
def run(ctx) -> None:
    """A SNAPSHOT job aimed at a thing group never reaches a thing added to the group afterwards,
    while a CONTINUOUS twin on the same group rolls out to that thing.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/key-concepts-jobs.html
    """
    iot = ctx.client("iot")
    original, _ = _new_thing(ctx, iot, "sim2real-grpjob-orig-")
    late, late_arn = _new_thing(ctx, iot, "sim2real-grpjob-late-")

    group = ctx.unique_name("sim2real-grpjob-")
    group_arn = iot.create_thing_group(
        thingGroupName=group, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["thingGroupArn"]
    ctx.on_cleanup(
        _teardown(lambda: iot.delete_thing_group(thingGroupName=group), "ResourceNotFoundException")
    )
    iot.add_thing_to_thing_group(thingGroupName=group, thingName=original)

    snapshot = _new_job(ctx, iot, group_arn, "SNAPSHOT")
    continuous = _new_job(ctx, iot, group_arn, "CONTINUOUS")

    _, rolled = _latency(
        lambda: (lambda j: j if {snapshot, continuous} <= set(j) else None)(_jobs_of(iot, original))
    )
    assert rolled[snapshot] == "QUEUED" and rolled[continuous] == "QUEUED", (
        f"the original member's executions read {sorted(rolled.values())!r}, expected both QUEUED"
    )

    iot.add_thing_to_thing_group(thingGroupName=group, thingArn=late_arn)
    latency, reached = _latency(lambda: continuous in _jobs_of(iot, late) and _jobs_of(iot, late))
    assert reached[continuous] == "QUEUED", (
        f"the continuous job's execution on the added thing reads {reached[continuous]!r}"
    )

    withheld = _absent_for(
        lambda: [s for j, s in _jobs_of(iot, late).items() if j == snapshot], latency
    )
    assert withheld == [], (
        f"the SNAPSHOT job reached a thing added after it was created: {withheld!r}"
    )

    # The per-job counters are aggregated after the executions exist, so the twin's is polled.
    _latency(
        lambda: iot.describe_job(jobId=continuous)["job"]["jobProcessDetails"].get(
            "numberOfQueuedThings"
        ) == 2
    )
    details = iot.describe_job(jobId=snapshot)["job"]["jobProcessDetails"]
    assert details["numberOfQueuedThings"] == 1, (
        f"the SNAPSHOT job counts {details.get('numberOfQueuedThings')!r} queued things, expected 1"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
