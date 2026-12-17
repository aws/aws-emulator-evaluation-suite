"""get-task-unknown-task-id-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'get-task-unknown-task-id-rejected'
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


def _error(fn) -> tuple:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetTask of a task id no assessment created, beside the control's real task, is refused with
    ResourceNotFoundException, and the task-id filter of ListTasks finds nothing for it.
    """
    asr = ctx.client("assurance")
    ids = _assessed_control(ctx, asr, ctx.unique_name("sim2real-behav-asr-"))
    real = f"{ids['controlId']}-DOC"
    unknown = f"{ids['controlId']}-R9"

    task = asr.get_task(**_task_key(ids), taskId=real)["task"]
    assert (task["taskId"], task["controlId"]) == (real, ids["controlId"]), (
        f"GetTask of the assessed task returned {task['taskId']!r} on {task['controlId']!r}"
    )

    got = _error(lambda: asr.get_task(**_task_key(ids), taskId=unknown))
    assert got == ("ResourceNotFoundException", "Task not found"), (
        f"GetTask of task id {unknown!r} was refused with {got!r}"
    )

    found = _list_tasks(asr, ids, [{"name": "task-id", "values": [unknown]}])
    assert found == [], f"task-id filter for {unknown!r} listed {found!r}"
    kept = [t["taskId"] for t in _list_tasks(asr, ids, [{"name": "task-id", "values": [real]}])]
    assert kept == [real], f"task-id filter for {real!r} listed {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
