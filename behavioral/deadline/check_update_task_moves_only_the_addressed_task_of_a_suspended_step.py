"""update-task-moves-only-the-addressed-task-of-a-suspended-step."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-task-moves-only-the-addressed-task-of-a-suspended-step"
GROUP = "task-state"
SERVICES = ["deadline"]

_TASK_ID = re.compile(r"^task-[0-9a-f]{32}-(0|[1-9][0-9]{0,9})$")
_STEP_ID = re.compile(r"^step-[0-9a-f]{32}$")


def _two_frame_template() -> str:
    return json.dumps({
        "specificationVersion": "jobtemplate-2023-09",
        "name": "two-frame-render",
        "steps": [{
            "name": "frames",
            "parameterSpace": {
                "taskParameterDefinitions": [{"name": "Frame", "type": "INT", "range": "1-2"}]
            },
            "script": {"actions": {"onRun": {"command": "/bin/echo", "args": ["frame"]}}},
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
    """UpdateTask moves only the addressed task of a suspended step, to CANCELED and then to
    SUCCEEDED, while the other task stays SUSPENDED and the step counts follow each move."""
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

    job_id = dl.create_job(
        farmId=farm_id, queueId=queue_id, priority=40, targetTaskRunStatus="SUSPENDED",
        template=_two_frame_template(), templateType="JSON",
    )["jobId"]
    assert re.fullmatch(r"job-[0-9a-f]{32}", job_id), f"CreateJob returned jobId {job_id!r}"
    ctx.on_cleanup(_teardown(
        lambda: _retire_job(dl, farm_id, queue_id, job_id), "ResourceNotFoundException"
    ))
    ids = {"farmId": farm_id, "queueId": queue_id, "jobId": job_id}
    _wait_for(ctx, lambda: dl.get_job(**ids)["lifecycleStatus"],
              lambda s: s == "CREATE_COMPLETE", "job lifecycleStatus CREATE_COMPLETE")

    steps = dl.list_steps(**ids)["steps"]
    assert len(steps) == 1, f"a one-step template produced {len(steps)} steps"
    step_id = steps[0]["stepId"]
    assert _STEP_ID.fullmatch(step_id), f"ListSteps returned stepId {step_id!r}"

    tasks = _wait_for(ctx, lambda: dl.list_tasks(stepId=step_id, **ids)["tasks"],
                      lambda t: len(t) == 2, "two tasks listed for a two-frame step")
    for t in tasks:
        assert _TASK_ID.fullmatch(t["taskId"]), f"ListTasks returned taskId {t['taskId']!r}"
    target, sibling = sorted(t["taskId"] for t in tasks)
    for tid in (target, sibling):
        _wait_for(ctx, lambda tid=tid: dl.get_task(stepId=step_id, taskId=tid, **ids)["runStatus"],
                  lambda s: s == "SUSPENDED", "task created SUSPENDED")

    out = _accepted(lambda: dl.update_task(
        stepId=step_id, taskId=target, targetRunStatus="CANCELED", **ids
    ))
    out.pop("ResponseMetadata", None)
    assert out == {}, f"UpdateTask answered {out!r}, expected an empty body"

    canceled = _wait_for(ctx, lambda: dl.get_task(stepId=step_id, taskId=target, **ids),
                         lambda t: t["runStatus"] == "CANCELED", "addressed task CANCELED")
    assert canceled["taskId"] == target, f"GetTask answered for {canceled['taskId']!r}"
    other = dl.get_task(stepId=step_id, taskId=sibling, **ids)
    assert other["runStatus"] == "SUSPENDED", (
        f"the sibling task moved to {other['runStatus']!r}; only the addressed task was updated"
    )
    counts = _wait_for(
        ctx, lambda: dl.get_step(stepId=step_id, **ids)["taskRunStatusCounts"],
        lambda c: c.get("CANCELED") == 1 and c.get("SUSPENDED") == 1,
        "step counts SUSPENDED=1 CANCELED=1",
    )
    assert sum(counts.values()) == 2, f"step counts {counts!r} do not sum to its two tasks"

    _accepted(lambda: dl.update_task(
        stepId=step_id, taskId=target, targetRunStatus="SUCCEEDED", **ids
    ))
    done = _wait_for(ctx, lambda: dl.get_task(stepId=step_id, taskId=target, **ids),
                     lambda t: t["runStatus"] == "SUCCEEDED", "addressed task SUCCEEDED")
    assert done["runStatus"] == "SUCCEEDED", f"the task ended {done['runStatus']!r}"
    counts = _wait_for(
        ctx, lambda: dl.get_step(stepId=step_id, **ids)["taskRunStatusCounts"],
        lambda c: c.get("SUCCEEDED") == 1 and c.get("SUSPENDED") == 1 and not c.get("CANCELED"),
        "step counts SUSPENDED=1 SUCCEEDED=1",
    )
    other = dl.get_task(stepId=step_id, taskId=sibling, **ids)
    assert other["runStatus"] == "SUSPENDED", (
        f"the sibling task moved to {other['runStatus']!r} after the second update"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
