"""update-task-client-token-replay-is-a-no-op-and-reuse-with-other-parameters-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-task-client-token-replay-is-a-no-op-and-reuse-with-other-parameters-rejected"
GROUP = "idempotency"
SERVICES = ["deadline"]


def _two_task_job() -> str:
    return json.dumps({
        "specificationVersion": "jobtemplate-2023-09",
        "name": "task-token-replay",
        "steps": [{
            "name": "pair",
            "parameterSpace": {
                "taskParameterDefinitions": [{"name": "Shot", "type": "INT", "range": "1-2"}]
            },
            "script": {"actions": {"onRun": {"command": "/bin/true"}}},
        }],
    })


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo`` and raises on anything but a not-found answer."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_log_group(logs, name: str, budget_s: float = 90.0) -> None:
    """Delete a service-made log group until three consecutive reads miss it."""
    stop = time.monotonic() + budget_s
    misses = 0
    while misses < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            misses = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            misses += 1
        if misses < 3:
            if time.monotonic() > stop:
                raise AssertionError(f"log group {name} still reappearing after {budget_s}s")
            time.sleep(2)


def _cap(ctx, want_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(10.0, min(want_s, left - 45.0))


def _until(ctx, read, ok, what: str, want_s: float = 120.0):
    """Poll ``read`` until ``ok`` holds on its value; raise with the last value otherwise."""
    stop = time.monotonic() + _cap(ctx, want_s)
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{what} did not hold; last read {seen!r}")
        time.sleep(2)


def _past_conflict(call):
    """Send ``call``, waiting out a busy-resource ConflictException up to ten attempts."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 15))


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; a success fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {got!r}")


def _close_job(dl, farm_id: str, queue_id: str, job_id: str) -> None:
    ids = {"farmId": farm_id, "queueId": queue_id, "jobId": job_id}
    _past_conflict(lambda: dl.update_job(targetTaskRunStatus="CANCELED", **ids))
    _past_conflict(lambda: dl.update_job(lifecycleStatus="ARCHIVED", **ids))


def _task_state(dl, ids: dict, task_id: str) -> tuple:
    task = dl.get_task(taskId=task_id, **ids)
    return task["runStatus"], task.get("updatedAt")


def _held(dl, ids: dict, task_id: str) -> list:
    """Three reads of the task's (runStatus, updatedAt), two seconds apart."""
    out = []
    for n in range(3):
        out.append(_task_state(dl, ids, task_id))
        if n < 2:
            time.sleep(2)
    return out


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UpdateTask resent with its client token and the same target succeeds without touching the
    task again, the token with another target is refused and leaves the task as it was, and an
    update under a fresh token still moves it.
    """
    dl = ctx.client("deadline")
    logs = ctx.client("logs")
    marker = {"sim2real": CHECK}

    farm_id = dl.create_farm(displayName=ctx.unique_name("sim2real-farm-"), tags=marker)["farmId"]
    ctx.on_cleanup(_teardown(lambda: dl.delete_farm(farmId=farm_id), "ResourceNotFoundException"))
    assert re.fullmatch(r"farm-[0-9a-f]{32}", farm_id), f"CreateFarm returned farmId {farm_id!r}"
    queue_id = dl.create_queue(
        farmId=farm_id, displayName=ctx.unique_name("sim2real-queue-"), tags=marker
    )["queueId"]
    assert re.fullmatch(r"queue-[0-9a-f]{32}", queue_id), (
        f"CreateQueue returned queueId {queue_id!r}"
    )
    ctx.on_cleanup(lambda: _drop_log_group(logs, f"/aws/deadline/{farm_id}/{queue_id}"))
    ctx.on_cleanup(_teardown(
        lambda: dl.delete_queue(farmId=farm_id, queueId=queue_id), "ResourceNotFoundException"
    ))

    job_id = dl.create_job(
        farmId=farm_id, queueId=queue_id, priority=30, targetTaskRunStatus="SUSPENDED",
        template=_two_task_job(), templateType="JSON",
    )["jobId"]
    ctx.on_cleanup(_teardown(
        lambda: _close_job(dl, farm_id, queue_id, job_id), "ResourceNotFoundException"
    ))
    assert re.fullmatch(r"job-[0-9a-f]{32}", job_id), f"CreateJob returned jobId {job_id!r}"
    job_ids = {"farmId": farm_id, "queueId": queue_id, "jobId": job_id}
    _until(ctx, lambda: dl.get_job(**job_ids)["lifecycleStatus"],
           lambda s: s == "CREATE_COMPLETE", "job lifecycleStatus CREATE_COMPLETE")
    steps = dl.list_steps(**job_ids)["steps"]
    assert len(steps) == 1, f"a one-step template listed {len(steps)} steps"
    step_id = steps[0]["stepId"]
    assert re.fullmatch(r"step-[0-9a-f]{32}", step_id), f"ListSteps returned stepId {step_id!r}"
    ids = dict(job_ids, stepId=step_id)
    tasks = _until(ctx, lambda: dl.list_tasks(**ids)["tasks"], lambda t: len(t) == 2,
                   "two tasks listed for a two-value parameter space")
    target, sibling = sorted(t["taskId"] for t in tasks)
    for tid in (target, sibling):
        assert re.fullmatch(r"task-[0-9a-f]{32}-(0|[1-9][0-9]{0,9})", tid), (
            f"ListTasks returned taskId {tid!r}"
        )
        _until(ctx, lambda tid=tid: dl.get_task(taskId=tid, **ids)["runStatus"],
               lambda s: s == "SUSPENDED", "a task of the suspended job reading SUSPENDED")

    token = str(uuid.uuid4())
    first = _past_conflict(lambda: dl.update_task(
        clientToken=token, taskId=target, targetRunStatus="CANCELED", **ids
    ))
    first_body = {k: v for k, v in first.items() if k != "ResponseMetadata"}
    assert first_body == {}, f"UpdateTask answered {first_body!r}, expected an empty body"
    _, stamp = _until(ctx, lambda: _task_state(dl, ids, target),
                      lambda s: s[0] == "CANCELED" and s[1] is not None,
                      "the addressed task CANCELED with an updatedAt")

    replay = _past_conflict(lambda: dl.update_task(
        clientToken=token, taskId=target, targetRunStatus="CANCELED", **ids
    ))
    replay_body = {k: v for k, v in replay.items() if k != "ResponseMetadata"}
    assert replay_body == first_body, (
        f"the replay answered {replay_body!r}, the first call {first_body!r}"
    )
    seen = _held(dl, ids, target)
    assert seen == [("CANCELED", stamp)] * 3, (
        f"after the replay the task read {seen!r}; expected CANCELED with updatedAt {stamp!r} "
        "unchanged, as the replay is not a second update"
    )

    got = _refusal(lambda: dl.update_task(
        clientToken=token, taskId=target, targetRunStatus="SUCCEEDED", **ids
    ))
    assert got == (
        "ValidationException",
        f"Request of UpdateTask with client token {token} is not valid. Either specify the "
        "request with the original parameters or use a different client token.",
    ), f"reusing the token with another target status answered {got!r}"
    seen = _held(dl, ids, target)
    assert seen == [("CANCELED", stamp)] * 3, (
        f"after the refused reuse the task read {seen!r}; expected ('CANCELED', {stamp!r})"
    )

    _past_conflict(lambda: dl.update_task(
        clientToken=str(uuid.uuid4()), taskId=target, targetRunStatus="SUCCEEDED", **ids
    ))
    _, done_stamp = _until(ctx, lambda: _task_state(dl, ids, target),
                           lambda s: s[0] == "SUCCEEDED",
                           "the task SUCCEEDED after an update under a fresh token")
    assert done_stamp is not None and done_stamp > stamp, (
        f"an update under a fresh token left updatedAt at {done_stamp!r}, not after {stamp!r}"
    )
    other = dl.get_task(taskId=sibling, **ids)["runStatus"]
    assert other == "SUSPENDED", f"the task never addressed moved to {other!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
