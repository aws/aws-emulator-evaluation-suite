"""batch-update-task-refuses-an-unknown-task-beside-an-applied-entry-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-update-task-refuses-an-unknown-task-beside-an-applied-entry-rejected"
GROUP = "task-state-batch"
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


def _error_code(call) -> str:
    """The Error.Code ``call`` raises; an unexpected success raises too."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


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


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """BatchUpdateTask reports a task index the step does not have as ResourceNotFoundException
    in errors[], while the valid entry beside it is applied and the other task stays put."""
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
        farmId=farm_id, queueId=queue_id, priority=35, targetTaskRunStatus="SUSPENDED",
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
    # Same step prefix, an index past the two tasks the step holds.
    unknown = target.rsplit("-", 1)[0] + "-7"
    assert unknown not in (target, sibling), f"the unknown task id collides: {unknown!r}"

    entry = {"stepId": step_id, "targetRunStatus": "CANCELED", **ids}
    out = _accepted(lambda: dl.batch_update_task(tasks=[
        {**entry, "taskId": target}, {**entry, "taskId": unknown},
    ]))
    errors = out["errors"]
    assert len(errors) == 1, f"expected one refused entry, got {errors!r}"
    err = errors[0]
    assert err["code"] == "ResourceNotFoundException", f"the unknown task was refused as {err['code']!r}"
    assert unknown in err["message"], "the refusal message does not name the refused task id"
    masked = err["message"].replace(unknown, "<task-id>")
    assert masked == "Resource of type task with id <task-id> does not exist.", (
        f"the refusal message reads {masked!r} with the task id masked"
    )
    where = {k: err[k] for k in ("farmId", "queueId", "jobId", "stepId", "taskId")}
    assert where == {**ids, "stepId": step_id, "taskId": unknown}, (
        f"the error entry names {where!r}, not the unknown task it refused"
    )

    canceled = _wait_for(ctx, lambda: dl.get_task(stepId=step_id, taskId=target, **ids),
                         lambda t: t["runStatus"] == "CANCELED", "valid entry applied: CANCELED")
    assert canceled["taskId"] == target, f"GetTask answered for {canceled['taskId']!r}"
    counts = _wait_for(
        ctx, lambda: dl.get_step(stepId=step_id, **ids)["taskRunStatusCounts"],
        lambda c: c.get("CANCELED") == 1 and c.get("SUSPENDED") == 1,
        "step counts SUSPENDED=1 CANCELED=1",
    )
    assert sum(counts.values()) == 2, f"step counts {counts!r}: the refused entry added a task"
    other = dl.get_task(stepId=step_id, taskId=sibling, **ids)
    assert other["runStatus"] == "SUSPENDED", (
        f"the sibling task moved to {other['runStatus']!r}; no entry addressed it"
    )
    code = _error_code(lambda: dl.get_task(stepId=step_id, taskId=unknown, **ids))
    assert code == "ResourceNotFoundException", f"GetTask of the refused id answered {code!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
