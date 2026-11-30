"""legacy-lambda-arn-absent-function-invoke-rejected-as-function-failed."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "legacy-lambda-arn-absent-function-invoke-rejected-as-function-failed"
GROUP = "lambda-arn-task"
SERVICES = ["stepfunctions"]

_SOURCE = "def handler(event, context):\n    return {'echo': event.get('word')}\n"


def _archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _SOURCE)
    return buf.getvalue()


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


def _with_propagation(call, code: str):
    """Retry ``call`` while a new role is not yet usable, answered as ``code``."""
    backoff = 1.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == 9:
                raise
        time.sleep(backoff)
        backoff = min(backoff * 2, 8.0)
    raise AssertionError("unreachable")


def _settle(ctx, sfn, arn: str) -> dict:
    """DescribeExecution once the execution is no longer RUNNING."""
    left = ctx.time_left()
    limit = time.monotonic() + (90 if left is None else min(90, max(left - 20, 5)))
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > limit:
            raise AssertionError(f"execution never left RUNNING: {desc!r}")
        time.sleep(1)


def _history(sfn, arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return [event for page in pages for event in page["events"]]


def _halt_and_delete(sfn, arn: str) -> None:
    """Stop whatever execution is still running, then delete the state machine."""
    pages = sfn.get_paginator("list_executions").paginate(stateMachineArn=arn,
                                                           statusFilter="RUNNING")
    for page in pages:
        for execution in page["executions"]:
            sfn.stop_execution(executionArn=execution["executionArn"])
    sfn.delete_state_machine(stateMachineArn=arn)


def _await_deleted(ctx, sfn, arn: str) -> str:
    """Poll DescribeStateMachine until it answers not-found, returning that message."""
    left = ctx.time_left()
    limit = time.monotonic() + (180 if left is None else min(180, max(left - 20, 5)))
    while True:
        try:
            desc = sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return exc.response["Error"].get("Message")
            raise
        if time.monotonic() > limit:
            raise AssertionError(f"state machine still {desc['status']!r} after its delete")
        time.sleep(2)


def _run_once_role_ready(ctx, sfn, machine_arn: str, payload: dict):
    """Start an execution, starting again while the fresh role cannot yet be assumed."""
    wait_s = 2.0
    for attempt in range(8):
        handle = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps(payload))
        desc = _settle(ctx, sfn, handle["executionArn"])
        if "not authorized to assume the provided role" not in (desc.get("cause") or "") \
                or attempt == 7:
            return handle, desc
        time.sleep(wait_s)
        wait_s = min(wait_s * 2, 10.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A Task naming the ARN of a function that does not exist fails with
    Lambda.ResourceNotFoundException after LambdaFunctionStarted, never LambdaFunctionStartFailed,
    while the same Task naming an existing function succeeds.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    sfn = ctx.client("stepfunctions")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    exec_role = ctx.unique_name("sim2real-behav-sfn-laf-fn-")
    exec_role_arn = iam.create_role(
        RoleName=exec_role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=marker,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=exec_role), "NoSuchEntity"))

    present = ctx.unique_name("sim2real-behav-sfn-laf-")
    present_arn = _with_propagation(
        lambda: lam.create_function(
            FunctionName=present, Runtime="python3.12", Role=exec_role_arn,
            Handler="index.handler", Code={"ZipFile": _archive()}, Timeout=10,
            Tags={"sim2real": CHECK},
        ),
        "InvalidParameterValueException",
    )["FunctionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=present),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=present, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    # A name this check never creates: the ARN shape is valid, the function is absent.
    absent_arn = (f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:"
                  f"{ctx.unique_name('sim2real-behav-sfn-laf-none-')}")

    sm_role = ctx.unique_name("sim2real-behav-sfn-laf-sm-")
    sm_role_arn = iam.create_role(
        RoleName=sm_role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=marker,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=sm_role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=sm_role, PolicyName="invoke-both",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "lambda:InvokeFunction",
                           "Resource": [present_arn, absent_arn]}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=sm_role, PolicyName="invoke-both"),
        "NoSuchEntity"))

    machines = {}
    for which, target in (("present", present_arn), ("absent", absent_arn)):
        body = {"StartAt": "Invoke",
                "States": {"Invoke": {"Type": "Task", "Resource": target, "End": True}}}
        arn = _with_propagation(
            lambda body=body: sfn.create_state_machine(
                name=ctx.unique_name("sim2real-behav-sfn-laf-"), definition=json.dumps(body),
                roleArn=sm_role_arn, tags=[{"key": "sim2real", "value": CHECK}],
            ),
            "AccessDeniedException",
        )["stateMachineArn"]
        ctx.on_cleanup(_teardown(lambda arn=arn: _halt_and_delete(sfn, arn),
                                 "StateMachineDoesNotExist"))
        machines[which] = arn

    good, good_desc = _run_once_role_ready(ctx, sfn, machines["present"], {"word": "kept"})
    assert good_desc["status"] == "SUCCEEDED", f"existing-function execution ended {good_desc!r}"
    assert json.loads(good_desc["output"]) == {"echo": "kept"}, (
        f"existing-function output was {good_desc.get('output')!r}")
    good_kinds = [e["type"] for e in _history(sfn, good["executionArn"])]
    assert "LambdaFunctionSucceeded" in good_kinds, f"control history types: {good_kinds!r}"

    bad = sfn.start_execution(stateMachineArn=machines["absent"],
                              input=json.dumps({"word": "lost"}))
    bad_desc = _settle(ctx, sfn, bad["executionArn"])
    assert bad_desc["status"] == "FAILED", f"absent-function execution ended {bad_desc!r}"
    assert bad_desc.get("error") == "Lambda.ResourceNotFoundException", (
        f"execution error was {bad_desc.get('error')!r}")
    assert absent_arn in bad_desc.get("cause", ""), (
        f"execution cause does not name the absent function: {bad_desc.get('cause')!r}")
    assert "output" not in bad_desc, f"a failed execution carried output: {bad_desc['output']!r}"

    history = _history(sfn, bad["executionArn"])
    kinds = [e["type"] for e in history]
    lambda_kinds = [k for k in kinds if k.startswith("LambdaFunction")]
    assert lambda_kinds == ["LambdaFunctionScheduled", "LambdaFunctionStarted",
                            "LambdaFunctionFailed"], (
        f"Lambda events for the absent function were {lambda_kinds!r}")
    failed = next(e for e in history if e["type"] == "LambdaFunctionFailed")
    failure = failed["lambdaFunctionFailedEventDetails"]
    assert failure.get("error") == "Lambda.ResourceNotFoundException", (
        f"LambdaFunctionFailed error was {failure.get('error')!r}")
    assert absent_arn in failure.get("cause", ""), (
        f"LambdaFunctionFailed cause does not name the function: {failure.get('cause')!r}")
    assert kinds[-1] == "ExecutionFailed", f"history did not end in ExecutionFailed: {kinds!r}"
    assert "TaskStateExited" not in kinds, f"the failed Task state was exited: {kinds!r}"

    for arn in machines.values():
        sfn.delete_state_machine(stateMachineArn=arn)
    for arn in machines.values():
        message = _await_deleted(ctx, sfn, arn)
        assert message == f"State Machine Does Not Exist: '{arn}'", (
            f"DescribeStateMachine after the delete answered {message!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
