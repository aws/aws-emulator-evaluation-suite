"""deleted-version-lets-its-running-execution-finish."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-version-lets-its-running-execution-finish"
GROUP = "versions"
SERVICES = ["stepfunctions"]

_TERMINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_machine(sfn, arn: str) -> None:
    """Delete the machine and read until it is DELETING or gone, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + 60
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the state machine still reads {status!r} 60s after its delete")
        time.sleep(2)


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-verdel-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _versions(sfn, sm_arn: str) -> set:
    arns, token = set(), None
    while True:
        page = sfn.list_state_machine_versions(
            stateMachineArn=sm_arn, **({"nextToken": token} if token else {})
        )
        arns.update(v["stateMachineVersionArn"] for v in page["stateMachineVersions"])
        token = page.get("nextToken")
        if not token:
            return arns


def _refusal(call) -> tuple[str, str]:
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Deleting a version does not end an execution already running on it: the run, held at an
    activity, completes with the worker's output, while StartExecution on the version is refused.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_DeleteStateMachineVersion.html
    """
    sfn = ctx.client("stepfunctions")
    activity_arn = sfn.create_activity(
        name=ctx.unique_name("sim2real-behav-verdel-act-"),
        tags=[{"key": "sim2real", "value": CHECK}],
    )["activityArn"]
    ctx.on_cleanup(_teardown(lambda a=activity_arn: sfn.delete_activity(activityArn=a),
                             "ActivityDoesNotExist"))
    role_arn = _execution_role(ctx)

    definition = json.dumps({
        "StartAt": "AwaitWorker",
        "States": {
            "AwaitWorker": {
                "Type": "Task", "Resource": activity_arn, "TimeoutSeconds": 600, "End": True,
            },
        },
    })
    name = ctx.unique_name("sim2real-behav-verdel-")
    delay = 1.0
    for attempt in range(8):
        try:
            made = sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn, publish=True,
                tags=[{"key": "sim2real", "value": CHECK}],
            )
            break
        except ClientError as exc:
            # A new role is refused until it reaches the service.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    sm_arn = made["stateMachineArn"]
    ctx.on_cleanup(_teardown(lambda a=sm_arn: _delete_machine(sfn, a), "StateMachineDoesNotExist"))
    version_arn = made["stateMachineVersionArn"]
    ctx.on_cleanup(_teardown(
        lambda a=version_arn: sfn.delete_state_machine_version(stateMachineVersionArn=a),
        "ResourceNotFound"))

    ticket = {"ticket": ctx.unique_name("t-")}
    run_arn = sfn.start_execution(stateMachineArn=version_arn, input=json.dumps(ticket))["executionArn"]
    ctx.on_cleanup(_teardown(lambda a=run_arn: sfn.stop_execution(executionArn=a),
                             "ExecutionDoesNotExist"))

    deadline = time.monotonic() + _cap(ctx, 180.0)
    while True:
        task = sfn.get_activity_task(activityArn=activity_arn, workerName="verdel-worker")
        if task.get("taskToken"):
            break
        if time.monotonic() > deadline:
            raise AssertionError("the execution never handed its task to the activity worker")
    assert json.loads(task["input"]) == ticket, (
        f"the activity task carried {task['input']!r}, expected the execution input {ticket!r}"
    )

    sfn.delete_state_machine_version(stateMachineVersionArn=version_arn)
    deadline = time.monotonic() + _cap(ctx, 60.0)
    while version_arn in _versions(sfn, sm_arn):
        if time.monotonic() > deadline:
            raise AssertionError("the deleted version is still listed after 60s")
        time.sleep(1)

    held = sfn.describe_execution(executionArn=run_arn)
    assert held["status"] == "RUNNING", (
        f"the execution held at the activity reads {held['status']!r} after its version's delete"
    )

    result = {"handled": ticket["ticket"]}
    sfn.send_task_success(taskToken=task["taskToken"], output=json.dumps(result))
    deadline = time.monotonic() + _cap(ctx, 120.0)
    while True:
        done = sfn.describe_execution(executionArn=run_arn)
        if done["status"] in _TERMINAL:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the execution still reads {done['status']!r} after the worker's success")
        time.sleep(1)
    assert done["status"] == "SUCCEEDED", f"the execution ended {done['status']!r}"
    assert json.loads(done["output"]) == result, (
        f"the execution's output is {done.get('output')!r}, expected the worker's {result!r}"
    )
    assert done.get("stateMachineVersionArn") == version_arn, (
        "the finished run no longer records the version it started on: "
        f"{done.get('stateMachineVersionArn')!r}"
    )

    got = _refusal(lambda: sfn.start_execution(stateMachineArn=version_arn))
    expected = ("StateMachineDoesNotExist", f"State Machine Version Does Not Exist: '{version_arn}'")
    assert got == expected, f"StartExecution on the deleted version answered {got!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
