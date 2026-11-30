"""task-reported-tolerated-failure-threshold-error-caught-by-named-catcher."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "task-reported-tolerated-failure-threshold-error-caught-by-named-catcher"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_ERROR = "States.ExceedToleratedFailureThreshold"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_gone(sfn, sm_arn: str, budget_s: float) -> None:
    """Poll DescribeStateMachine until the machine is gone or reports DELETING."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=sm_arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still {status!r} after {budget_s}s")
        time.sleep(2)


def _role(ctx) -> str:
    """A role Step Functions may assume, carrying no permissions: activity tasks need none."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-thr-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create_machine(ctx, sfn, definition: dict, role_arn: str) -> str:
    """Create the machine, retrying while the fresh role is not yet assumable."""
    name = ctx.unique_name("sim2real-sfn-thr-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
            continue
        ctx.on_cleanup(lambda a=arn: _wait_gone(sfn, a, max(10.0, min(60.0, _time_left(ctx)))))
        ctx.on_cleanup(_teardown(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                                 "StateMachineDoesNotExist"))
        return arn
    raise AssertionError("unreachable")


def _finish(sfn, exec_arn: str, budget_s: float) -> dict:
    """Poll DescribeExecution until the execution leaves RUNNING."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {budget_s}s")
        time.sleep(1)


def _visited(sfn, exec_arn: str) -> list:
    """Names of the states entered, read from the execution history in event order."""
    names = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn):
        for ev in page["events"]:
            if ev["type"].endswith("StateEntered"):
                names.append(ev["stateEnteredEventDetails"]["name"])
    return names


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Task whose worker reports States.ExceedToleratedFailureThreshold is caught by a Catch
    naming that error, which writes the error and cause at its ResultPath and keeps the input;
    a Catch naming only States.Timeout leaves the execution failed with that error.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))
    role_arn = _role(ctx)

    act_name = ctx.unique_name("sim2real-sfn-thr-")
    act_arn = sfn.create_activity(name=act_name, tags=[{"key": "sim2real", "value": CHECK}])[
        "activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=act_arn),
                             "ActivityDoesNotExist"))

    def machine(caught: str) -> str:
        """A machine whose activity Task has one Catch naming ``caught``."""
        return _create_machine(ctx, sfn, {
            "StartAt": "Work",
            "States": {
                "Work": {
                    "Type": "Task", "Resource": act_arn, "TimeoutSeconds": 180,
                    "ResultPath": "$.result",
                    "Catch": [{"ErrorEquals": [caught], "ResultPath": "$.caught",
                               "Next": "Handled"}],
                    "End": True,
                },
                "Handled": {"Type": "Pass", "End": True},
            },
        }, role_arn)

    def fail_once(sm_arn: str) -> str:
        """Start an execution and have the worker report the threshold error for it."""
        exec_arn = sfn.start_execution(
            stateMachineArn=sm_arn, name=ctx.unique_name("thr-"),
            input=json.dumps({"job": "j-7"}),
        )["executionArn"]
        ctx.on_cleanup(_teardown(lambda: sfn.stop_execution(executionArn=exec_arn),
                                 "ExecutionDoesNotExist"))
        task = sfn.get_activity_task(activityArn=act_arn, workerName="w1")
        token = task.get("taskToken", "")
        assert token, f"no activity task was handed out for the running execution: {task!r}"
        assert json.loads(task["input"]) == {"job": "j-7"}, (
            f"the activity task carried input {task['input']!r}, expected the execution input"
        )
        sfn.send_task_failure(taskToken=token, error=_ERROR, cause="two of three items failed")
        return exec_arn

    other_arn = fail_once(machine("States.Timeout"))
    other = _finish(sfn, other_arn, max(10.0, min(120.0, _time_left(ctx) - 30)))
    got = (other["status"], other.get("error"), other.get("cause"))
    assert got == ("FAILED", _ERROR, "two of three items failed"), (
        f"with only a catcher naming States.Timeout the execution ended {got!r}, expected it "
        f"to fail with the reported error and cause"
    )
    other_path = _visited(sfn, other_arn)
    assert other_path == ["Work"], (
        f"states entered were {other_path!r}, expected a catcher naming another error not to "
        f"enter Handled"
    )

    exec_arn = fail_once(machine(_ERROR))
    desc = _finish(sfn, exec_arn, max(10.0, min(120.0, _time_left(ctx) - 30)))
    assert desc["status"] == "SUCCEEDED", (
        f"execution ended {desc['status']!r} ({desc.get('error')!r}), expected the Catch to "
        f"recover it"
    )
    out = json.loads(desc["output"])
    assert out == {"job": "j-7", "caught": {"Error": _ERROR,
                                            "Cause": "two of three items failed"}}, (
        f"recovered output was {out!r}, expected the input plus the error at $.caught"
    )
    path = _visited(sfn, exec_arn)
    assert path == ["Work", "Handled"], f"states entered were {path!r}, expected Work then Handled"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
