"""update-task-status-priority-due-date-read-back."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'update-task-status-priority-due-date-read-back'
GROUP = 'tasks'
SERVICES = ['assurance']

_ASSESSMENT_WAIT_S = 900.0
_RUNNING = ("SCHEDULED", "IN_PROGRESS")
_GONE = "ResourceNotFoundException"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_framework(asr, env_arn, fw, ver, group_id, control_id) -> None:
    """A draft framework is emptied first; a published one takes its controls with it."""
    try:
        status = asr.get_framework(environmentArn=env_arn, framework=fw,
                                   frameworkVersion=ver)["framework"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _GONE:
            return
        raise
    if status == "PENDING":
        asr.delete_control(environmentArn=env_arn, framework=fw, frameworkVersion=ver,
                           controlId=control_id)
        asr.delete_control_group(environmentArn=env_arn, framework=fw, frameworkVersion=ver,
                                 controlId=group_id)
    asr.delete_framework(environmentArn=env_arn, framework=fw, frameworkVersion=ver)


def _assessed_control(ctx, asr, name: str) -> dict:
    """Builds a single-account environment, a project and a one-control document framework,
    enables it and runs one control assessment to its end; returns what identifies the task."""
    env_arn = asr.create_environment(
        environmentName=name, environmentScope="SINGLE_ACCOUNT", regions=[ctx.region],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["environmentArn"]
    ctx.on_cleanup(_teardown(lambda: asr.delete_environment(environmentArn=env_arn), _GONE))
    assert env_arn.startswith(f"arn:aws:assurance:{ctx.region}:{ctx.account}:environment/"), (
        f"environment ARN has an unexpected form: {env_arn!r}"
    )
    project = name
    asr.create_project(environmentArn=env_arn, project=project,
                       resourceFilters=[f"tag:sim2real-scope={name}"])
    ctx.on_cleanup(_teardown(lambda: asr.delete_project(environmentArn=env_arn, project=project),
                             _GONE))
    fw, ver, group_id, control_id = name, "1.0", "RET", "RET-1"
    asr.create_framework(environmentArn=env_arn, framework=fw, frameworkVersion=ver,
                         title="Record keeping")
    ctx.on_cleanup(lambda: _drop_framework(asr, env_arn, fw, ver, group_id, control_id))
    asr.create_control_group(environmentArn=env_arn, framework=fw, frameworkVersion=ver,
                             controlId=group_id, title="Retention")
    asr.create_control(
        environmentArn=env_arn, framework=fw, frameworkVersion=ver, controlId=control_id,
        parentControlId=group_id, title="Data retention policy",
        description="Management approves a written data retention policy.",
        requirements=[{"id": "R1", "description": "An approved data retention policy exists."}],
        workflowType="document",
    )
    asr.publish_framework(environmentArn=env_arn, framework=fw, frameworkVersion=ver)
    asr.enable_framework(environmentArn=env_arn, framework=fw, frameworkVersion=ver,
                         project=project, assessmentMode="CONTINUOUS")
    ctx.on_cleanup(_teardown(lambda: asr.disable_framework(
        environmentArn=env_arn, framework=fw, frameworkVersion=ver, project=project), _GONE))
    ids = {"environmentArn": env_arn, "project": project, "framework": fw,
           "frameworkVersion": ver, "controlId": control_id}
    assessment_id = asr.start_assessment(**ids)["assessmentId"]
    left = ctx.time_left()
    budget = _ASSESSMENT_WAIT_S if left is None else max(30.0, min(_ASSESSMENT_WAIT_S, left - 90.0))
    deadline = time.monotonic() + budget
    delay = 2.0
    while True:
        status = asr.get_assessment(assessmentId=assessment_id, **ids)["status"]
        if status not in _RUNNING:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"assessment still {status!r} after {budget:.0f}s")
        time.sleep(delay)
        delay = min(delay * 2, 15.0)
    # A document control with no evidence leaves its requirement unmet.
    assert status == "NEEDS_ATTENTION", f"assessment ended {status!r}, expected 'NEEDS_ATTENTION'"
    return dict(ids, environment=env_arn.rsplit("/", 1)[1], assessmentId=assessment_id)


def _task_key(ids: dict) -> dict:
    return {k: ids[k] for k in ("environmentArn", "project", "framework", "frameworkVersion",
                                "controlId")}


def _list_tasks(asr, ids: dict, filters=None) -> list:
    kwargs = {"environmentArn": ids["environmentArn"], "project": ids["project"]}
    if filters:
        kwargs["filters"] = filters
    out, token = [], None
    while True:
        page = asr.list_tasks(**kwargs, **({"nextToken": token} if token else {}))
        out.extend(page["tasks"])
        token = page.get("nextToken")
        if not token:
            return out


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateTask changes a task's priority without moving its due date, then sets status and due
    date; GetTask and the status filter of ListTasks read the new values back.

    Reference: https://docs.aws.amazon.com/assurance/latest/userguide/remediation-tasks.html
    """
    asr = ctx.client("assurance")
    ids = _assessed_control(ctx, asr, ctx.unique_name("sim2real-behav-asr-"))
    key = dict(_task_key(ids), taskId=f"{ids['controlId']}-DOC")

    before = asr.get_task(**key)["task"]
    assert (before["status"], before["priority"]) == ("OPEN", "HIGH"), (
        f"new task is {before['status']!r}/{before['priority']!r}, expected OPEN/HIGH"
    )

    lowered = asr.update_task(**key, priority="LOW")["task"]
    assert (lowered["priority"], lowered["status"]) == ("LOW", "OPEN"), (
        f"priority update answered {lowered['priority']!r}/{lowered['status']!r}, expected LOW/OPEN"
    )
    assert lowered["dueAt"] == before["dueAt"], (
        f"changing priority moved dueAt from {before['dueAt']!r} to {lowered['dueAt']!r}"
    )

    due = datetime.combine(before["createdAt"].astimezone(timezone.utc).date()
                           + timedelta(days=90), datetime.min.time(), tzinfo=timezone.utc)
    moved = asr.update_task(**key, status="PENDING", dueAt=due)["task"]
    assert moved["status"] == "PENDING", f"status update answered {moved['status']!r}"
    assert moved["dueAt"] == due, f"dueAt update answered {moved['dueAt']!r}, sent {due!r}"

    read = asr.get_task(**key)["task"]
    got = (read["status"], read["priority"], read["dueAt"])
    assert got == ("PENDING", "LOW", due), f"GetTask read {got!r}, expected PENDING/LOW/{due!r}"
    assert read["title"] == before["title"], (
        f"title changed from {before['title']!r} to {read['title']!r} on a status update"
    )
    assert read["updatedAt"] >= before["updatedAt"], (
        f"updatedAt went back from {before['updatedAt']!r} to {read['updatedAt']!r}"
    )

    pending = [t["taskId"] for t in _list_tasks(asr, ids, [{"name": "status", "values": ["PENDING"]}])]
    assert pending == [key["taskId"]], f"status PENDING listed {pending!r}"
    still_open = [t["taskId"] for t in _list_tasks(asr, ids, [{"name": "status", "values": ["OPEN"]}])]
    assert still_open == [], f"status OPEN listed {still_open!r} after the move to PENDING"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
