"""direct-lambda-task-passes-empty-null-and-empty-string-payloads-through-as-output."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "direct-lambda-task-passes-empty-null-and-empty-string-payloads-through-as-output"
GROUP = "execution-output"
SERVICES = ["lambda", "stepfunctions"]

_LABEL = {"sim2real": "empty-payloads"}
_STREAMS_NOTHING = (
    "export const handler = awslambda.streamifyResponse(async (event, stream) => { stream.end(); });\n"
)
_RETURNS_NULL = "export const handler = async () => null;\n"
_RETURNS_EMPTY = "export const handler = async () => '';\n"
_ROLE_ARN = re.compile(r"^arn:aws[a-z-]*:iam::\d{12}:role/sim2real-[a-z0-9-]+$")
_FN_ARN = re.compile(r"^arn:aws[a-z-]*:lambda:[a-z0-9-]+:\d{12}:function:sim2real-[a-z0-9-]+$")
_SM_ARN = re.compile(r"^arn:aws[a-z-]*:states:[a-z0-9-]+:\d{12}:stateMachine:sim2real-[a-z0-9-]+$")
_EXEC_ARN = re.compile(r"^arn:aws[a-z-]*:states:[a-z0-9-]+:\d{12}:execution:sim2real-[a-z0-9-]+:[0-9a-f-]{36}$")
# Causes Step Functions reports while a role it was just handed is not yet usable.
_PROPAGATION = ("is not authorized to assume the provided role", "security token included in the request is invalid")


def _budget(ctx, floor_s: float, cap_s: float) -> float:
    """Seconds a wait may take: what the runner has left, kept between a floor and a cap."""
    left = ctx.time_left()
    return cap_s if left is None else max(floor_s, min(cap_s, left - 20.0))


def _ignore_missing(undo, *missing: str):
    """A cleanup that treats only the resource's own not-found codes as already deleted."""

    def _undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _undo


def _reap_log_group(ctx, logs, name: str) -> None:
    """Delete a function's log group until three reads in a row find it gone."""
    deadline = time.monotonic() + _budget(ctx, 10.0, 60.0)
    clean = 0
    while True:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            _ignore_missing(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")()
        else:
            clean += 1
            if clean == 3:
                return
        if time.monotonic() > deadline:
            raise AssertionError(f"log group {name} kept reappearing; {clean} clean reads")
        time.sleep(1.0)


def _role(ctx, iam, principal: str, statements: list) -> str:
    """A role only ``principal`` may assume, with one inline policy; both removed at the end."""
    name = ctx.unique_name("sim2real-xsvc-role-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _LABEL.items()])["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert _ROLE_ARN.match(arn), f"CreateRole returned an ARN of unexpected shape: {arn!r}"
    iam.put_role_policy(RoleName=name, PolicyName="task",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_ignore_missing(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="task"), "NoSuchEntity"))
    return arn


def _function(ctx, lam, logs, role_arn: str, source: str) -> str:
    """A nodejs22.x function from one in-memory module; retried while its new role propagates."""
    name = ctx.unique_name("sim2real-xsvc-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(ctx, logs, f"/aws/lambda/{name}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("index.mjs", source)
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="nodejs22.x", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=15, MemorySize=128, Tags=_LABEL,
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 8.0))
    ctx.on_cleanup(_ignore_missing(lambda: lam.delete_function(FunctionName=name),
                                   "ResourceNotFoundException"))
    assert _FN_ARN.match(arn), f"CreateFunction returned an ARN of unexpected shape: {arn!r}"
    lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _delete_machine(ctx, sfn, arn: str) -> None:
    """Delete a state machine and wait until it reads gone, so its role outlives it."""
    _ignore_missing(lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist")()
    deadline = time.monotonic() + _budget(ctx, 10.0, 240.0)
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("state machine still readable after its delete")
        time.sleep(1.0)


def _machine(ctx, sfn, role_arn: str, definition: dict) -> str:
    """A tagged state machine; its delete waits until the machine reads gone."""
    name = ctx.unique_name("sim2real-xsvc-sm-")
    arn = sfn.create_state_machine(
        name=name, definition=json.dumps(definition), roleArn=role_arn,
        tags=[{"key": k, "value": v} for k, v in _LABEL.items()],
    )["stateMachineArn"]
    ctx.on_cleanup(lambda: _delete_machine(ctx, sfn, arn))
    assert _SM_ARN.match(arn), f"CreateStateMachine returned an ARN of unexpected shape: {arn!r}"
    return arn


def _finish(ctx, sfn, machine: str, payload: dict):
    """Start one execution and poll it to a terminal status; returns (describe, history events)."""
    ex = sfn.start_execution(stateMachineArn=machine, input=json.dumps(payload))["executionArn"]
    assert _EXEC_ARN.match(ex), f"StartExecution returned an ARN of unexpected shape: {ex!r}"
    deadline = time.monotonic() + _budget(ctx, 30.0, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=ex)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after its wait; last read {desc['status']!r}")
        time.sleep(1.0)
    events = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=ex):
        events.extend(page["events"])
    return desc, events


def _settled(ctx, sfn, machine: str, payload: dict):
    """Run until the execution role is usable: an attempt refused for propagation is rerun."""
    for attempt in range(8):
        desc, events = _finish(ctx, sfn, machine, payload)
        if not any(p in (desc.get("cause") or "") for p in _PROPAGATION):
            return desc, events
        time.sleep(min(2.0 * (attempt + 1), 8.0))
    raise AssertionError(f"the execution role never became usable; last cause {desc.get('cause')!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A terminal function-ARN Task hands a zero-byte, 'null' or '""' payload through unchanged as
    the LambdaFunctionSucceeded and execution output, a response-streaming handler included,
    while lambda:invoke reports the zero-byte payload as Payload null.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    sfn = ctx.client("stepfunctions")
    logs = ctx.client("logs")
    fn_role = _role(ctx, iam, "lambda.amazonaws.com", [{
        "Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": "*"}])
    fns = {
        "stream": _function(ctx, lam, logs, fn_role, _STREAMS_NOTHING),
        "null": _function(ctx, lam, logs, fn_role, _RETURNS_NULL),
        "empty": _function(ctx, lam, logs, fn_role, _RETURNS_EMPTY),
    }
    payloads = {"stream": "", "null": "null", "empty": '""'}
    for key, arn in fns.items():
        got = lam.invoke(FunctionName=arn, Payload=b"{}")
        body = got["Payload"].read().decode()
        assert got.get("FunctionError") is None and body == payloads[key], (
            f"{key}: Lambda answered FunctionError={got.get('FunctionError')!r} payload={body!r}, "
            f"expected payload {payloads[key]!r}"
        )

    arns = list(fns.values())
    sm_role = _role(ctx, iam, "states.amazonaws.com", [{
        "Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": arns + [f"{a}:*" for a in arns]}])
    machine = _machine(ctx, sfn, sm_role, {"StartAt": "Route", "States": {
        "Route": {"Type": "Choice", "Default": "Wrapped", "Choices": [
            {"Variable": "$.fn", "StringEquals": key, "Next": key.title()} for key in fns]},
        **{key.title(): {"Type": "Task", "Resource": arn, "End": True} for key, arn in fns.items()},
        "Wrapped": {"Type": "Task", "Resource": "arn:aws:states:::lambda:invoke",
                    "Parameters": {"FunctionName": fns["stream"], "Payload.$": "$"}, "End": True},
    }})

    for key, payload in payloads.items():
        desc, events = _settled(ctx, sfn, machine, {"fn": key})
        assert desc["status"] == "SUCCEEDED", (
            f"{key}: the execution must succeed, got {desc['status']!r} {desc.get('error')!r} {desc.get('cause')!r}"
        )
        assert desc.get("output") == payload, f"{key}: execution output was {desc.get('output')!r}, expected {payload!r}"
        kinds = [e["type"] for e in events]
        assert kinds.count("LambdaFunctionScheduled") == 1 and "LambdaFunctionFailed" not in kinds, (
            f"{key}: history was {kinds!r}"
        )
        done = [e["lambdaFunctionSucceededEventDetails"] for e in events if e["type"] == "LambdaFunctionSucceeded"]
        assert len(done) == 1 and done[0].get("output") == payload, (
            f"{key}: LambdaFunctionSucceeded output was {[d.get('output') for d in done]!r}, expected {payload!r}"
        )
        final = [e["executionSucceededEventDetails"].get("output") for e in events if e["type"] == "ExecutionSucceeded"]
        assert final == [payload], f"{key}: ExecutionSucceeded output was {final!r}"

    desc, events = _settled(ctx, sfn, machine, {"fn": "wrapped"})
    assert desc["status"] == "SUCCEEDED", f"lambda:invoke of the streaming handler ended {desc['status']!r}"
    wrapped = json.loads(desc["output"])
    assert "Payload" in wrapped and wrapped["Payload"] is None, (
        f"lambda:invoke must report the zero-byte payload as Payload null, got {wrapped.get('Payload', '<absent>')!r}"
    )
    assert (wrapped.get("StatusCode"), wrapped.get("ExecutedVersion")) == (200, "$LATEST"), (
        f"lambda:invoke envelope was StatusCode={wrapped.get('StatusCode')!r} ExecutedVersion={wrapped.get('ExecutedVersion')!r}"
    )
    task_out = [e["taskSucceededEventDetails"].get("output") for e in events if e["type"] == "TaskSucceeded"]
    assert task_out == [desc["output"]], "TaskSucceeded must carry the execution's output"

    # Deleted in the body so the wait, which ends once the machine reads gone, uses the body's budget.
    _delete_machine(ctx, sfn, machine)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
