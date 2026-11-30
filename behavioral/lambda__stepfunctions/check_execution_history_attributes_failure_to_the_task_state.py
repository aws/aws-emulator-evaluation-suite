"""execution-history-attributes-failure-to-the-task-state."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execution-history-attributes-failure-to-the-task-state"
GROUP = "execution-history"
SERVICES = ['lambda', 'stepfunctions']

_TAGS = {"sim2real:managed": "true", "sim2real": "sfn-history-attribution"}
_TAGLIST = [{"Key": k, "Value": v} for k, v in _TAGS.items()]
_SFN_TAGLIST = [{"key": k, "value": v} for k, v in _TAGS.items()]

_FAIL_MESSAGE = "sim2real: required field 'targetBucket' is absent from the configuration"

_FAIL_SRC = (
    "def handler(event, context):\n"
    "    raise RuntimeError(%r)\n" % (_FAIL_MESSAGE,)
)
_OK_SRC = (
    "def handler(event, context):\n"
    "    return {'ok': True, 'echo': event}\n"
)


def _poll_until(probe, predicate, *, timeout_s=180.0, interval_s=1.0, description="condition"):
    """Poll probe() until predicate(value); raise on the deadline."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _zip_handler(src: str) -> bytes:
    """One-file deployment package built in memory."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("handler.py", src)
    return buf.getvalue()


def _make_role(ctx, iam, service, statements):
    """One role trusted by one AWS service with one inline policy; cleanups registered LIFO."""
    name = ctx.unique_name("sim2real-scn-role-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=_TAGLIST,
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    iam.put_role_policy(RoleName=name, PolicyName="inline",
                        PolicyDocument=json.dumps({"Version": "2012-10-17",
                                                   "Statement": statements}))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"))
    return arn


_FN_CREATE_TIMEOUT_S = 240


def _create_function(ctx, lam, src, role_arn):
    """Create an inline-source function, retrying while a fresh role is not yet assumable by Lambda
    (create_function fails InvalidParameterValueException until IAM propagates).
    """
    name = ctx.unique_name("sim2real-scn-fn-")
    deadline = time.monotonic() + _FN_CREATE_TIMEOUT_S
    last = None
    while time.monotonic() < deadline:
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn,
                Handler="handler.handler", Code={"ZipFile": _zip_handler(src)},
                Timeout=20, Tags=_TAGS,
            )["FunctionArn"]
            # Cleanup is LIFO: the function is deleted before its log group, or the group returns.
            ctx.on_cleanup(lambda: _reap_log_group(ctx, f"/aws/lambda/{name}"))
            ctx.on_cleanup(lambda: lam.delete_function(FunctionName=name))
            lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
            return name, arn
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "InvalidParameterValueException":
                raise
            last = exc.response.get("Error", {})
            time.sleep(5.0)
    raise AssertionError(
        f"no Lambda became creatable within {_FN_CREATE_TIMEOUT_S}s; last error {last!r}"
    )


def _reap_log_group(ctx, name: str, *, rounds: int = 4) -> int:
    """Delete a log group until it stays gone; raise when it keeps reappearing.

    delete_function leaves /aws/lambda/<fn>, and a buffered stream can flush and recreate it.
    """
    logs = ctx.client("logs")
    for _ in range(rounds):
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
                raise
        time.sleep(2.0)
        for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=name):
            if any(g["logGroupName"] == name for g in page.get("logGroups") or []):
                break
        else:
            return 0
    raise RuntimeError(f"log group {name} kept reappearing after {rounds} delete rounds")


def _asl(target_arn: str, state: str = "InvokeProcessingLambda") -> str:
    """A single LambdaInvoke task with no Retry block, so nothing masks the handler's exception."""
    return json.dumps({"StartAt": state, "States": {state: {
        "Type": "Task", "Resource": "arn:aws:states:::lambda:invoke",
        "Parameters": {"FunctionName": target_arn, "Payload.$": "$"}, "End": True}}})


def _create_state_machine(ctx, sfn, definition, role_arn):
    name = ctx.unique_name("sim2real-scn-sm-")
    arn = sfn.create_state_machine(name=name, definition=definition, roleArn=role_arn,
                                  type="STANDARD", tags=_SFN_TAGLIST)["stateMachineArn"]
    ctx.on_cleanup(lambda: sfn.delete_state_machine(stateMachineArn=arn))
    return name, arn


def _run_to_terminal(sfn, sm_arn, *, name=None, payload='{"executionType": "scheduled"}'):
    """Start one execution and poll it to a terminal status."""
    ex = sfn.start_execution(
        stateMachineArn=sm_arn,
        name=name or ("sim2real-x-" + uuid.uuid4().hex[:12]),
        input=payload,
    )["executionArn"]
    return _poll_until(lambda: sfn.describe_execution(executionArn=ex),
                       lambda d: d["status"] != "RUNNING",
                       description=f"execution {ex} reached a terminal status")


def _history(sfn, execution_arn: str) -> list[dict]:
    """The whole execution history, paginated, in execution order."""
    events = []
    for page in sfn.get_paginator("get_execution_history").paginate(
            executionArn=execution_arn):
        events.extend(page.get("events") or [])
    return events


_TRUST_BARRIER_TIMEOUT_S = 240


def _await_role_assumable(sfn, control_sm_arn):
    """Run control executions until one succeeds: a new role's trust is not immediately honoured,
    and early executions fail States.TaskFailed with "not authorized to assume the provided role".
    """
    deadline = time.monotonic() + _TRUST_BARRIER_TIMEOUT_S
    last = {}
    while time.monotonic() < deadline:
        last = _run_to_terminal(sfn, control_sm_arn)
        if last["status"] == "SUCCEEDED":
            return last
        time.sleep(5.0)
    raise AssertionError(
        f"the control state machine never reached SUCCEEDED within {_TRUST_BARRIER_TIMEOUT_S}s, so "
        f"no downstream failure could be attributed to the handler: last status "
        f"{last.get('status')!r}, cause {(last.get('cause') or '')[:300]!r}"
    )


@tags('axis:happy-path', 'concern:e2e', 'dp:api', 'plane:data')
def run(ctx) -> None:
    """The history names the failed state, and a failed task state is never exited
    (TaskFailed -> ExecutionFailed, no TaskStateExited), while the twin success run exits normally.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    sfn = ctx.client("stepfunctions")

    fn_role = _make_role(ctx, iam, "lambda.amazonaws.com", [
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                       "logs:PutLogEvents"], "Resource": "*"}])
    _, fail_arn = _create_function(ctx, lam, _FAIL_SRC, fn_role)
    _, ok_arn = _create_function(ctx, lam, _OK_SRC, fn_role)
    sm_role = _make_role(ctx, iam, "states.amazonaws.com", [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": [fail_arn, ok_arn]}])
    _, sm_ok = _create_state_machine(ctx, sfn, _asl(ok_arn), sm_role)
    _, sm_fail = _create_state_machine(ctx, sfn, _asl(fail_arn), sm_role)

    control = _await_role_assumable(sfn, sm_ok)
    ok_events = _history(sfn, control["executionArn"])
    ok_types = [e["type"] for e in ok_events]
    assert ok_types == ["ExecutionStarted", "TaskStateEntered", "TaskScheduled", "TaskStarted",
                        "TaskSucceeded", "TaskStateExited", "ExecutionSucceeded"], (
        f"the control history must record the full enter/succeed/exit sequence, got {ok_types!r}"
    )

    got = _run_to_terminal(sfn, sm_fail)
    assert got["status"] == "FAILED", f"the subject execution must be FAILED, got {got['status']!r}"
    events = _history(sfn, got["executionArn"])
    types = [e["type"] for e in events]
    assert types == ["ExecutionStarted", "TaskStateEntered", "TaskScheduled", "TaskStarted",
                     "TaskFailed", "ExecutionFailed"], (
        f"a task whose Lambda raises records enter/schedule/start/fail and then fails the "
        f"execution; got {types!r}"
    )
    entered = [e for e in events if e["type"] == "TaskStateEntered"]
    assert len(entered) == 1, f"exactly one task state is entered, got {len(entered)}: {types!r}"
    assert entered[0]["stateEnteredEventDetails"]["name"] == "InvokeProcessingLambda", (
        f"the entered event must name the DECLARED state, which is how the failing state is "
        f"derived; got {entered[0]['stateEnteredEventDetails']!r}"
    )
    assert "TaskStateExited" not in types, (
        f"a state whose task failed is never exited — an emulator that emits TaskStateExited anyway "
        f"makes a failed state indistinguishable from a successful one; got {types!r}"
    )
    failed = [e for e in events if e["type"] == "TaskFailed"][0]
    assert failed["taskFailedEventDetails"]["error"] == "RuntimeError", (
        f"the TaskFailed event carries the function's own error type, got "
        f"{failed['taskFailedEventDetails']!r}"
    )
    assert failed["taskFailedEventDetails"]["resource"] == "invoke", (
        f"the failing task's resource is the optimized integration's action, got "
        f"{failed['taskFailedEventDetails']!r}"
    )
    assert events[-1]["type"] == "ExecutionFailed", (
        f"the last history event of a failed execution is ExecutionFailed, got {types!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
