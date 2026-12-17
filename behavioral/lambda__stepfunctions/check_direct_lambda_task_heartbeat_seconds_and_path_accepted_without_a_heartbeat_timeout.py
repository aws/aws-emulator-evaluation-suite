"""direct-lambda-task-heartbeat-seconds-and-path-accepted-without-a-heartbeat-timeout."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "direct-lambda-task-heartbeat-seconds-and-path-accepted-without-a-heartbeat-timeout"
GROUP = "task-timeouts"
SERVICES = ["lambda", "stepfunctions"]

_LABEL = {"sim2real": "lambda-heartbeat"}
_RETURNS_OK = "export const handler = async () => ({ result: 'ok' });\n"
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


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A function-ARN Task accepts HeartbeatSeconds 60 and a HeartbeatSecondsPath resolving to 60 and
    succeeds with the function's output, scheduling it once with no heartbeat member and no timeout;
    the same HeartbeatSeconds on a request-response dynamodb:getItem Task is accepted at create.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    sfn = ctx.client("stepfunctions")
    logs = ctx.client("logs")
    raw_history: list[str] = []
    sfn.meta.events.register(
        "after-call.sfn.GetExecutionHistory",
        lambda http_response, **_: raw_history.append(http_response.content.decode()),
    )
    fn_role = _role(ctx, iam, "lambda.amazonaws.com", [{
        "Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": "*"}])
    fn = _function(ctx, lam, logs, fn_role, _RETURNS_OK)
    sm_role = _role(ctx, iam, "states.amazonaws.com", [{
        "Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": [fn, f"{fn}:*"]}])

    fixed = _machine(ctx, sfn, sm_role, {"StartAt": "Call", "States": {"Call": {
        "Type": "Task", "Resource": fn, "HeartbeatSeconds": 60, "End": True}}})
    by_path = _machine(ctx, sfn, sm_role, {"StartAt": "Call", "States": {"Call": {
        "Type": "Task", "Resource": fn, "HeartbeatSecondsPath": "$.heartbeat", "End": True}}})
    stored = json.loads(sfn.describe_state_machine(stateMachineArn=fixed)["definition"])
    assert stored["States"]["Call"].get("HeartbeatSeconds") == 60, (
        f"the stored definition must keep HeartbeatSeconds 60, got {stored['States']['Call']!r}"
    )

    for label, machine, payload in (("HeartbeatSeconds", fixed, {}), ("HeartbeatSecondsPath", by_path, {"heartbeat": 60})):
        desc, events = _settled(ctx, sfn, machine, payload)
        assert desc["status"] == "SUCCEEDED", (
            f"{label}: the execution must succeed, got {desc['status']!r} {desc.get('error')!r} {desc.get('cause')!r}"
        )
        assert json.loads(desc["output"]) == {"result": "ok"}, f"{label}: output was {desc['output']!r}"
        kinds = [e["type"] for e in events]
        assert kinds == ["ExecutionStarted", "TaskStateEntered", "LambdaFunctionScheduled", "LambdaFunctionStarted",
                         "LambdaFunctionSucceeded", "TaskStateExited", "ExecutionSucceeded"], (
            f"{label}: history must schedule the function once and time nothing out, got {kinds!r}"
        )
        # One more read of the settled execution's history, kept as the bytes AWS sent.
        raw_history.clear()
        sfn.get_execution_history(executionArn=desc["executionArn"], maxResults=1000)
        scheduled = [e for e in json.loads(raw_history[-1])["events"] if e["type"] == "LambdaFunctionScheduled"]
        assert len(scheduled) == 1, f"{label}: {len(scheduled)} LambdaFunctionScheduled events on the wire"
        details = scheduled[0]["lambdaFunctionScheduledEventDetails"]
        assert details.get("resource") == fn and json.loads(details.get("input")) == payload, (
            f"{label}: LambdaFunctionScheduled named input {details.get('input')!r} and a resource "
            f"{'equal' if details.get('resource') == fn else 'unequal'} to the function"
        )
        assert "heartbeatInSeconds" not in details, (
            f"{label}: LambdaFunctionScheduled carried heartbeatInSeconds={details['heartbeatInSeconds']!r}"
        )

    getitem = _machine(ctx, sfn, sm_role, {"StartAt": "Read", "States": {"Read": {
        "Type": "Task", "Resource": "arn:aws:states:::dynamodb:getItem", "HeartbeatSeconds": 60,
        "Parameters": {"TableName": "unused", "Key": {"pk": {"S": "unused"}}}, "End": True}}})
    stored = json.loads(sfn.describe_state_machine(stateMachineArn=getitem)["definition"])
    assert stored["States"]["Read"].get("HeartbeatSeconds") == 60, (
        f"the request-response definition must keep HeartbeatSeconds 60, got {stored['States']['Read']!r}"
    )

    # Deleted in the body so each wait, which ends once the machine reads gone, uses the body's budget.
    for machine in (fixed, by_path, getitem):
        _delete_machine(ctx, sfn, machine)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
