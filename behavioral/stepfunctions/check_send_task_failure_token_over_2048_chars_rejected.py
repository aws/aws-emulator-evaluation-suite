"""send-task-failure-token-over-2048-chars-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-task-failure-token-over-2048-chars-rejected"
GROUP = "activity-task-token-length"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}
_ERROR = "Worker.Declined"


def _definition(activity_arn: str) -> dict:
    """One activity task whose failure is caught, so a failed task still ends the run cleanly."""
    return {
        "StartAt": "Work",
        "States": {
            "Work": {
                "Type": "Task",
                "Resource": activity_arn,
                "TimeoutSeconds": 120,
                "Catch": [{"ErrorEquals": ["States.ALL"], "ResultPath": "$.caught", "Next": "Recovered"}],
                "End": True,
            },
            "Recovered": {"Type": "Succeed"},
        },
    }


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded with keys {sorted(result)!r}")


def _create_machine(sfn, name: str, role_arn: str, definition: dict) -> str:
    """Create the state machine, retrying while the new role is not yet assumable."""
    for attempt in range(8):
        try:
            return sfn.create_state_machine(
                name=name,
                definition=json.dumps(definition),
                roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            # IAM propagation of the role just created exposes no condition to poll.
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _retire_machine(sfn, arn: str) -> None:
    """Delete the state machine and wait until AWS has accepted the delete."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(2)
    raise AssertionError("state machine never reached DELETING after its delete")


def _stop_if_running(sfn, execution_arn: str) -> None:
    if sfn.describe_execution(executionArn=execution_arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=execution_arn)


def _finished(sfn, execution_arn: str) -> dict:
    deadline = time.monotonic() + 60
    while True:
        described = sfn.describe_execution(executionArn=execution_arn)
        if described["status"] != "RUNNING":
            return described
        if time.monotonic() > deadline:
            raise AssertionError("execution still RUNNING 60 s after the task failure was sent")
        time.sleep(1)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """SendTaskFailure refuses a task token longer than 2048 characters as a length violation and
    a 2048-character one as an invalid token; the real token stays usable and fails the task.
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-sfn-tok-role-")
    machine_name = ctx.unique_name("sim2real-sfn-tok-sm-")
    activity_name = ctx.unique_name("sim2real-sfn-tok-act-")

    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    activity_arn = sfn.create_activity(name=activity_name, tags=[{"key": "sim2real", "value": CHECK}])[
        "activityArn"
    ]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=activity_arn), "ActivityDoesNotExist"))

    machine_arn = _create_machine(sfn, machine_name, role_arn, _definition(activity_arn))
    ctx.on_cleanup(lambda arn=machine_arn: _retire_machine(sfn, arn))

    execution_arn = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps({"job": "j-17"}))[
        "executionArn"
    ]
    ctx.on_cleanup(lambda arn=execution_arn: _stop_if_running(sfn, arn))

    task = sfn.get_activity_task(activityArn=activity_arn, workerName="worker-a")
    token = task.get("taskToken") or ""
    assert token, "GetActivityTask returned no task token for the scheduled activity task"
    assert json.loads(task["input"]) == {"job": "j-17"}, f"the activity task carries input {task.get('input')!r}"
    assert len(token) <= 2048, f"the issued task token is {len(token)} characters, over its 2048 maximum"

    over = "T" * 2049
    got = _refusal(lambda: sfn.send_task_failure(taskToken=over, error=_ERROR))
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'taskToken' failed to satisfy constraint: "
        "Member must have length less than or equal to 2048",
    )
    assert got == expected, f"a 2049-character token gave {got!r}, expected {expected!r}"

    got = _refusal(lambda: sfn.send_task_failure(taskToken="T" * 2048, error=_ERROR))
    expected = ("InvalidToken", "Invalid Token: 'Invalid token'")
    assert got == expected, f"a 2048-character forged token gave {got!r}, expected {expected!r}"

    sfn.send_task_failure(taskToken=token, error=_ERROR, cause="inventory locked")
    final = _finished(sfn, execution_arn)
    assert final["status"] == "SUCCEEDED", f"the caught task failure ended the run {final['status']!r}"
    caught = json.loads(final["output"])["caught"]
    assert caught == {"Error": _ERROR, "Cause": "inventory locked"}, (
        f"the catcher saw {caught!r}, expected the error and cause sent with the real token"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
