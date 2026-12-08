"""batch-update-job-applies-a-different-change-to-each-of-two-jobs."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-update-job-applies-a-different-change-to-each-of-two-jobs"
GROUP = "job-batch"
SERVICES = ["deadline"]

_JOB_ID = re.compile(r"^job-[0-9a-f]{32}$")


def _one_task_template(label: str) -> str:
    return json.dumps({
        "specificationVersion": "jobtemplate-2023-09",
        "name": label,
        "steps": [{
            "name": "only",
            "script": {"actions": {"onRun": {"command": "/bin/echo", "args": [label]}}},
        }],
    })


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, budget_s: float = 90.0) -> None:
    """Delete the queue's log group until three reads in a row find it gone."""
    end = time.monotonic() + budget_s
    absent = 0
    while absent < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < 3:
            if time.monotonic() > end:
                raise AssertionError(f"log group {name} kept coming back for {budget_s}s")
            time.sleep(2)


def _budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 45.0))


def _wait_for(ctx, read, done, what: str, cap_s: float = 120.0):
    """Read until ``done`` holds; raise naming the last value when the budget runs out."""
    end = time.monotonic() + _budget(ctx, cap_s)
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > end:
            raise AssertionError(f"{what} never held; last read {last!r}")
        time.sleep(2)


def _accepted(call):
    """Send ``call`` until AWS stops answering that the farm is busy, at most ten times."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 15))


def _retire_job(dl, farm_id: str, queue_id: str, job_id: str) -> None:
    """Cancel the job's open tasks, then archive it once AWS accepts the archive."""
    ids = {"farmId": farm_id, "queueId": queue_id, "jobId": job_id}
    _accepted(lambda: dl.update_job(targetTaskRunStatus="CANCELED", **ids))
    _accepted(lambda: dl.update_job(lifecycleStatus="ARCHIVED", **ids))


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """One BatchUpdateJob request applies each entry to its own job only: the first job takes the
    new priority and retry limit, the second job's tasks are canceled, and errors[] is empty."""
    dl = ctx.client("deadline")
    logs = ctx.client("logs")
    marker = {"sim2real": CHECK}

    farm_id = dl.create_farm(displayName=ctx.unique_name("sim2real-farm-"), tags=marker)["farmId"]
    ctx.on_cleanup(_teardown(lambda: dl.delete_farm(farmId=farm_id), "ResourceNotFoundException"))
    assert re.fullmatch(r"farm-[0-9a-f]{32}", farm_id), f"CreateFarm returned farmId {farm_id!r}"
    queue_id = dl.create_queue(
        farmId=farm_id, displayName=ctx.unique_name("sim2real-queue-"), tags=marker
    )["queueId"]
    # The service writes queue logs to a group the queue's deletion leaves behind.
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/deadline/{farm_id}/{queue_id}"))
    ctx.on_cleanup(_teardown(
        lambda: dl.delete_queue(farmId=farm_id, queueId=queue_id), "ResourceNotFoundException"
    ))
    assert re.fullmatch(r"queue-[0-9a-f]{32}", queue_id), f"CreateQueue returned queueId {queue_id!r}"

    jobs = []
    for label in ("first-shot", "second-shot"):
        job_id = dl.create_job(
            farmId=farm_id, queueId=queue_id, priority=20, maxRetriesPerTask=3,
            targetTaskRunStatus="SUSPENDED", template=_one_task_template(label),
            templateType="JSON",
        )["jobId"]
        assert _JOB_ID.fullmatch(job_id), f"CreateJob returned jobId {job_id!r}"
        ctx.on_cleanup(_teardown(
            lambda j=job_id: _retire_job(dl, farm_id, queue_id, j), "ResourceNotFoundException"
        ))
        jobs.append(job_id)
    first, second = jobs
    scope = {"farmId": farm_id, "queueId": queue_id}
    for job_id in jobs:
        _wait_for(ctx, lambda j=job_id: dl.get_job(jobId=j, **scope),
                  lambda g: g["lifecycleStatus"] == "CREATE_COMPLETE"
                  and g.get("taskRunStatus") == "SUSPENDED",
                  "job CREATE_COMPLETE with its task SUSPENDED")

    out = _accepted(lambda: dl.batch_update_job(jobs=[
        {"jobId": first, "priority": 85, "maxRetriesPerTask": 1, **scope},
        {"jobId": second, "targetTaskRunStatus": "CANCELED", **scope},
    ]))
    assert out["errors"] == [], f"BatchUpdateJob refused entries it should apply: {out['errors']!r}"

    for job_id in jobs:
        _wait_for(ctx, lambda j=job_id: dl.get_job(jobId=j, **scope),
                  lambda g: g["lifecycleStatus"] == "UPDATE_SUCCEEDED",
                  "job lifecycleStatus UPDATE_SUCCEEDED after the batch")
    a = dl.get_job(jobId=first, **scope)
    assert (a["priority"], a["maxRetriesPerTask"]) == (85, 1), (
        f"first job has (priority, maxRetriesPerTask) {(a['priority'], a['maxRetriesPerTask'])!r}"
        " after its update settled"
    )
    assert a.get("taskRunStatus") == "SUSPENDED", (
        f"first job's tasks moved to {a.get('taskRunStatus')!r}; its entry set no run status"
    )
    b = _wait_for(ctx, lambda: dl.get_job(jobId=second, **scope),
                  lambda g: g.get("taskRunStatus") == "CANCELED", "second job's tasks CANCELED")
    assert (b["priority"], b["maxRetriesPerTask"]) == (20, 3), (
        f"second job took (priority, maxRetriesPerTask) {(b['priority'], b['maxRetriesPerTask'])!r};"
        " only its run status was updated"
    )
    assert b.get("taskRunStatusCounts", {}).get("CANCELED") == 1, (
        f"second job counts {b.get('taskRunStatusCounts')!r}, expected its one task CANCELED"
    )
    listed = {
        j["jobId"]: (j["priority"], j.get("taskRunStatus"))
        for page in dl.get_paginator("list_jobs").paginate(**scope) for j in page["jobs"]
    }
    assert listed == {first: (85, "SUSPENDED"), second: (20, "CANCELED")}, (
        f"ListJobs shows (priority, taskRunStatus) {listed!r} for the queue's two jobs"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
