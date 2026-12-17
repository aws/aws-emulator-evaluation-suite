"""oversized-error-cause-emptied-by-direct-lambda-task-truncated-by-invoke-and-fail."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "oversized-error-cause-emptied-by-direct-lambda-task-truncated-by-invoke-and-fail"
GROUP = "error-propagation"
SERVICES = ["lambda", "stepfunctions"]

_LABEL = {"sim2real": "error-cause-bound"}
_BOUND = 32768
_HANDLER = "def handler(event, context):\n    raise Exception('a' * int(event['size']))\n"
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
    """A python3.12 function from one in-memory module; retried while its new role propagates."""
    name = ctx.unique_name("sim2real-xsvc-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(ctx, logs, f"/aws/lambda/{name}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("app.py", source)
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="app.handler",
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
    """Causes are bounded at 32768 characters: lambda:invoke and Fail states cut a longer one to
    32765 characters plus '...', counting characters rather than UTF-8 bytes, while a direct
    function-ARN Task reports an empty cause for an error document past the bound.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    sfn = ctx.client("stepfunctions")
    logs = ctx.client("logs")

    fn_role = _role(ctx, iam, "lambda.amazonaws.com", [{
        "Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": "*"}])
    fn = _function(ctx, lam, logs, fn_role, _HANDLER)
    sm_role = _role(ctx, iam, "states.amazonaws.com", [{
        "Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": [fn, f"{fn}:*"]}])

    def route(value: str, target: str) -> dict:
        return {"Variable": "$.route", "StringEquals": value, "Next": target}

    machine = _machine(ctx, sfn, sm_role, {"StartAt": "Route", "States": {
        "Route": {"Type": "Choice", "Default": "Direct", "Choices": [
            route("invoke", "Invoke"), route("at", "FailAt"), route("past", "FailPast"),
            route("wide", "FailWide"), route("wide-past", "FailWidePast")]},
        "Direct": {"Type": "Task", "Resource": fn, "End": True},
        "Invoke": {"Type": "Task", "Resource": "arn:aws:states:::lambda:invoke",
                   "Parameters": {"FunctionName": fn, "Payload.$": "$"}, "End": True},
        "FailAt": {"Type": "Fail", "Error": "Bounded", "Cause": "b" * _BOUND},
        "FailPast": {"Type": "Fail", "Error": "Bounded", "Cause": "b" * (_BOUND + 1)},
        "FailWide": {"Type": "Fail", "Error": "Bounded", "Cause": "\u00e9" * 20000},
        "FailWidePast": {"Type": "Fail", "Error": "Bounded", "Cause": "\u00e9" * (_BOUND + 1)},
    }})

    def failure(route_to: str, size: int, error: str) -> str:
        """Run one route; assert it FAILED with ``error`` and every history cause equal; return the cause."""
        desc, events = _settled(ctx, sfn, machine, {"route": route_to, "size": size})
        assert desc["status"] == "FAILED", f"route {route_to!r} must fail, got {desc['status']!r}"
        assert desc.get("error") == error, f"route {route_to!r} error was {desc.get('error')!r}, expected {error!r}"
        cause = desc.get("cause")
        assert isinstance(cause, str), f"route {route_to!r} DescribeExecution carried no cause member"
        reported = [(e["type"], d["cause"]) for e in events for k, d in e.items()
                    if k.endswith("EventDetails") and isinstance(d, dict) and "cause" in d]
        assert reported and reported[-1][0] == "ExecutionFailed", (
            f"route {route_to!r} history causes came from {[t for t, _ in reported]!r}"
        )
        diverging = [t for t, c in reported if c != cause]
        assert not diverging, f"route {route_to!r}: events {diverging!r} carry a cause unlike DescribeExecution's"
        return cause

    # Under the bound the direct Task keeps the function's whole error document.
    small = failure("direct", 30000, "Exception")
    doc = json.loads(small)
    assert (doc["errorType"], doc["errorMessage"]) == ("Exception", "a" * 30000), (
        f"a 30000-character message must arrive whole, got type {doc.get('errorType')!r} and "
        f"a message of {len(doc.get('errorMessage', ''))} characters"
    )

    # Past the bound the direct Task reports the error name with an empty cause.
    big_direct = failure("direct", 40000, "Exception")
    assert big_direct == "", (
        f"a direct Task's oversized cause must be empty, got {len(big_direct)} characters ending {big_direct[-12:]!r}"
    )

    # The lambda:invoke integration cuts the same document to the bound and marks the cut.
    big_invoke = failure("invoke", 40000, "Exception")
    head = '{"errorMessage":"'
    expected = head + "a" * (_BOUND - 3 - len(head)) + "..."
    assert big_invoke == expected, (
        f"lambda:invoke must cut the cause to {_BOUND} characters ending '...', got {len(big_invoke)} "
        f"characters starting {big_invoke[:24]!r} and ending {big_invoke[-12:]!r}"
    )

    at = failure("at", 0, "Bounded")
    assert at == "b" * _BOUND, f"a {_BOUND}-character Fail cause must be kept whole, got {len(at)} ending {at[-6:]!r}"
    past = failure("past", 0, "Bounded")
    assert past == "b" * (_BOUND - 3) + "...", (
        f"a {_BOUND + 1}-character Fail cause must become {_BOUND - 3} characters plus '...', "
        f"got {len(past)} ending {past[-6:]!r}"
    )
    wide = failure("wide", 0, "Bounded")
    assert wide == "\u00e9" * 20000, (
        f"20000 two-byte characters (40000 UTF-8 bytes) must be kept whole, got {len(wide)} characters"
    )
    wide_past = failure("wide-past", 0, "Bounded")
    assert wide_past == "\u00e9" * (_BOUND - 3) + "...", (
        f"{_BOUND + 1} two-byte characters must be cut by characters to {_BOUND - 3} plus '...', got "
        f"{len(wide_past)} characters ({len(wide_past.encode())} bytes) ending {wide_past[-6:]!r}"
    )

    # Deleted in the body so the wait, which ends once the machine reads gone, uses the body's budget.
    _delete_machine(ctx, sfn, machine)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
