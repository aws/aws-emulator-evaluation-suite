"""legacy-lambda-arn-task-timeout-records-lambda-function-timed-out."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "legacy-lambda-arn-task-timeout-records-lambda-function-timed-out"
GROUP = "lambda-arn-task"
SERVICES = ["stepfunctions"]

_HANDLER = (
    "import time\n"
    "\n"
    "def handler(event, context):\n"
    "    time.sleep(event['pause'])\n"
    "    return {'slept': event['pause']}\n"
)
_TASK_TIMEOUT_S = 2


def _bundle() -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("worker.py", _HANDLER)
    return raw.getvalue()


def _teardown(undo, *gone_codes: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _until_propagated(call, code: str):
    """Retry ``call`` while a freshly created role still answers ``code`` (IAM propagation)."""
    pause = 1.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("unreachable")


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap_s if left is None else min(cap_s, max(left - 20, 5)))


def _finish(ctx, sfn, execution_arn: str) -> dict:
    """Poll DescribeExecution until the execution leaves RUNNING."""
    stop_at = _deadline(ctx, 120)
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > stop_at:
            raise AssertionError(f"execution still RUNNING at its deadline: {desc!r}")
        time.sleep(1)


def _events(sfn, execution_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    return [event for page in pages for event in page["events"]]


def _stop_and_delete(sfn, arn: str) -> None:
    """Stop any execution still running, then delete the state machine."""
    pages = sfn.get_paginator("list_executions").paginate(stateMachineArn=arn,
                                                           statusFilter="RUNNING")
    for page in pages:
        for execution in page["executions"]:
            sfn.stop_execution(executionArn=execution["executionArn"])
    sfn.delete_state_machine(stateMachineArn=arn)


def _gone(ctx, sfn, arn: str) -> str:
    """Poll DescribeStateMachine after a delete until it answers not-found; return the message."""
    stop_at = _deadline(ctx, 180)
    while True:
        try:
            desc = sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return exc.response["Error"].get("Message")
            raise
        if time.monotonic() > stop_at:
            raise AssertionError(f"state machine still described after its delete: {desc['status']!r}")
        time.sleep(2)


def _first_run(ctx, sfn, machine_arn: str, payload: dict):
    """Start the first execution; while the new role is not yet assumable, start it again."""
    pause = 2.0
    for attempt in range(8):
        started = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps(payload))
        desc = _finish(ctx, sfn, started["executionArn"])
        if "not authorized to assume the provided role" not in (desc.get("cause") or "") \
                or attempt == 7:
            return started, desc
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Task naming a function ARN directly records LambdaFunctionTimedOut when TimeoutSeconds
    elapses first, and its Catch receives States.Timeout; a quick invocation records success.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    sfn = ctx.client("stepfunctions")
    label = [{"Key": "sim2real", "Value": CHECK}]

    fn_role = ctx.unique_name("sim2real-behav-sfn-lto-fn-")
    fn_role_arn = iam.create_role(
        RoleName=fn_role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=label,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=fn_role), "NoSuchEntity"))

    function = ctx.unique_name("sim2real-behav-sfn-lto-")
    function_arn = _until_propagated(
        lambda: lam.create_function(
            FunctionName=function, Runtime="python3.12", Role=fn_role_arn,
            Handler="worker.handler", Code={"ZipFile": _bundle()}, Timeout=15,
            Tags={"sim2real": CHECK},
        ),
        "InvalidParameterValueException",
    )["FunctionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=function),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=function, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    sm_role = ctx.unique_name("sim2real-behav-sfn-lto-sm-")
    sm_role_arn = iam.create_role(
        RoleName=sm_role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=label,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=sm_role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=sm_role, PolicyName="invoke-one-function",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "lambda:InvokeFunction",
                           "Resource": function_arn}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=sm_role, PolicyName="invoke-one-function"),
        "NoSuchEntity"))

    definition = {
        "StartAt": "CallFunction",
        "States": {
            "CallFunction": {
                "Type": "Task",
                "Resource": function_arn,
                "TimeoutSeconds": _TASK_TIMEOUT_S,
                "Catch": [{"ErrorEquals": ["States.Timeout"], "ResultPath": "$.fault",
                           "Next": "TimedOutPath"}],
                "End": True,
            },
            "TimedOutPath": {"Type": "Pass", "End": True},
        },
    }
    machine_arn = _until_propagated(
        lambda: sfn.create_state_machine(
            name=ctx.unique_name("sim2real-behav-sfn-lto-"), definition=json.dumps(definition),
            roleArn=sm_role_arn, tags=[{"key": "sim2real", "value": CHECK}],
        ),
        "AccessDeniedException",
    )["stateMachineArn"]
    ctx.on_cleanup(_teardown(lambda: _stop_and_delete(sfn, machine_arn),
                             "StateMachineDoesNotExist"))

    # Positive control: an invocation that returns inside the timeout.
    quick, quick_desc = _first_run(ctx, sfn, machine_arn, {"pause": 0})
    assert quick_desc["status"] == "SUCCEEDED", f"quick execution ended {quick_desc!r}"
    assert json.loads(quick_desc["output"]) == {"slept": 0}, (
        f"quick execution output was {quick_desc.get('output')!r}, expected the function's result")
    quick_types = [e["type"] for e in _events(sfn, quick["executionArn"])]
    assert "LambdaFunctionSucceeded" in quick_types, f"quick history types: {quick_types!r}"
    assert "LambdaFunctionTimedOut" not in quick_types, f"quick history types: {quick_types!r}"

    slow = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps({"pause": 10}))
    slow_desc = _finish(ctx, sfn, slow["executionArn"])
    assert slow_desc["status"] == "SUCCEEDED", (
        f"the Catch on States.Timeout should complete the execution, got {slow_desc!r}")
    output = json.loads(slow_desc["output"])
    assert output.get("pause") == 10, f"Catch output lost the state input: {output!r}"
    assert output.get("fault", {}).get("Error") == "States.Timeout", (
        f"Catch ResultPath held {output.get('fault')!r}, expected Error States.Timeout")

    history = _events(sfn, slow["executionArn"])
    kinds = [e["type"] for e in history]
    scheduled = [e for e in history if e["type"] == "LambdaFunctionScheduled"]
    assert len(scheduled) == 1, f"expected one LambdaFunctionScheduled, history types {kinds!r}"
    details = scheduled[0]["lambdaFunctionScheduledEventDetails"]
    assert details["resource"] == function_arn, f"scheduled resource was {details['resource']!r}"
    assert details.get("timeoutInSeconds") == _TASK_TIMEOUT_S, (
        f"scheduled timeoutInSeconds was {details.get('timeoutInSeconds')!r}")

    timed_out = [e for e in history if e["type"] == "LambdaFunctionTimedOut"]
    assert len(timed_out) == 1, f"expected one LambdaFunctionTimedOut, history types {kinds!r}"
    assert timed_out[0]["lambdaFunctionTimedOutEventDetails"].get("error") == "States.Timeout", (
        f"timed-out details were {timed_out[0]['lambdaFunctionTimedOutEventDetails']!r}")
    for unexpected in ("LambdaFunctionSucceeded", "LambdaFunctionFailed", "TaskTimedOut"):
        assert unexpected not in kinds, f"{unexpected} recorded for a timed-out call: {kinds!r}"
    assert kinds.index("LambdaFunctionTimedOut") > kinds.index("LambdaFunctionScheduled"), (
        f"timeout recorded before the schedule: {kinds!r}")
    entered = [e["stateEnteredEventDetails"]["name"] for e in history
               if e["type"] == "PassStateEntered"]
    assert entered == ["TimedOutPath"], f"Pass states entered after the timeout: {entered!r}"

    sfn.delete_state_machine(stateMachineArn=machine_arn)
    message = _gone(ctx, sfn, machine_arn)
    assert message == f"State Machine Does Not Exist: '{machine_arn}'", (
        f"DescribeStateMachine after the delete answered {message!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
