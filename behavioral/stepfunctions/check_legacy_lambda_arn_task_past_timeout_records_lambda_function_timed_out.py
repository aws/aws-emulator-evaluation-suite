"""legacy-lambda-arn-task-past-timeout-records-lambda-function-timed-out."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "legacy-lambda-arn-task-past-timeout-records-lambda-function-timed-out"
GROUP = "task-timeouts"
SERVICES = ["stepfunctions"]

_HANDLER = (
    "import time\n"
    "\n"
    "def handler(event, context):\n"
    "    time.sleep(event['hold'])\n"
    "    return {'held': event['hold']}\n"
)
_TASK_TIMEOUT_S = 2
_HOLD_S = 7


_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _shaped(value, pattern: str, what: str) -> str:
    """Return ``value`` once it fully matches ``pattern``, so a malformed id fails where it is minted."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} does not have the shape {pattern}: "
        f"{type(value).__name__} of {len(str(value))} chars, {str(value).count(':')} colons")
    return value


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group still present after {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


def _make_role(ctx, iam, service: str, statements: list) -> str:
    """A role trusted by ``service`` with one inline policy, both removed in cleanup."""
    name = ctx.unique_name("sim2real-sfn-lto-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statements:
        doc = {"Version": "2012-10-17", "Statement": statements}
        iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(doc))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity"))
    return arn


def _zip_handler() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("app.py", _HANDLER)
    return buf.getvalue()


def _create_function(ctx, lam, logs, iam) -> str:
    fn = ctx.unique_name("sim2real-sfn-lto-fn-")[:64]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    role = _make_role(ctx, iam, "lambda.amazonaws.com", [])
    for attempt in range(8):
        try:
            arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role, Handler="app.handler",
                Code={"ZipFile": _zip_handler()}, Timeout=30, MemorySize=128,
                Tags={"sim2real": CHECK})["FunctionArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    shape = f"arn:aws:lambda:{re.escape(ctx.region)}:{ctx.account}:function:{re.escape(fn)}"
    return _shaped(arn, shape, "FunctionArn")


def _finish(sfn, execution_arn: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {budget_s:.0f}s")
        time.sleep(1)


def _stop_if_running(sfn, execution_arn: str) -> None:
    if sfn.describe_execution(executionArn=execution_arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=execution_arn)


def _history(sfn, execution_arn: str) -> list:
    events = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn):
        events.extend(page["events"])
    return events


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A Task naming the function ARN as its Resource, held past TimeoutSeconds, records
    LambdaFunctionTimedOut with error States.Timeout and fails the execution with it.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    sfn = ctx.client("stepfunctions")

    fn_arn = _create_function(ctx, lam, logs, iam)
    sfn_role = _make_role(ctx, iam, "states.amazonaws.com", [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": [fn_arn, f"{fn_arn}:*"]}])
    # fixed-wait: IAM propagation exposes no condition to poll; the bounded retry at first use decides.
    time.sleep(8)

    definition = {"StartAt": "Call", "States": {"Call": {
        "Type": "Task", "Resource": fn_arn, "TimeoutSeconds": _TASK_TIMEOUT_S, "End": True}}}
    sm_name = ctx.unique_name("sim2real-sfn-lto-sm-")[:80]
    for attempt in range(8):
        try:
            sm_arn = sfn.create_state_machine(
                name=sm_name, definition=json.dumps(definition), roleArn=sfn_role,
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=sm_arn),
                             "StateMachineDoesNotExist"))
    prefix = f"arn:aws:states:{re.escape(ctx.region)}:{ctx.account}"
    _shaped(sm_arn, f"{prefix}:stateMachine:{re.escape(sm_name)}", "stateMachineArn")
    execution_shape = f"{prefix}:execution:{re.escape(sm_name)}:{_UUID}"

    # Positive control: a call that returns inside the timeout succeeds on the same Task.
    for attempt in range(6):
        ok_arn = sfn.start_execution(stateMachineArn=sm_arn, input=json.dumps({"hold": 0}))["executionArn"]
        ctx.on_cleanup(_teardown(lambda a=ok_arn: _stop_if_running(sfn, a),
                                 "ExecutionDoesNotExist"))
        _shaped(ok_arn, execution_shape, "control executionArn")
        ok = _finish(sfn, ok_arn, 90)
        if ok["status"] == "SUCCEEDED" or attempt == 5:
            break
        time.sleep(2 ** min(attempt, 3))
    assert ok["status"] == "SUCCEEDED", (
        f"a call returning inside {_TASK_TIMEOUT_S}s ended {ok['status']!r}: "
        f"{ok.get('error')!r} {ok.get('cause')!r}")
    assert json.loads(ok["output"]) == {"held": 0}, f"control output was {ok.get('output')!r}"
    ok_types = [e["type"] for e in _history(sfn, ok_arn)]
    assert "LambdaFunctionSucceeded" in ok_types, f"control history types: {ok_types!r}"
    assert "LambdaFunctionTimedOut" not in ok_types, f"control recorded a timeout: {ok_types!r}"

    slow_arn = sfn.start_execution(stateMachineArn=sm_arn,
                                   input=json.dumps({"hold": _HOLD_S}))["executionArn"]
    ctx.on_cleanup(_teardown(lambda: _stop_if_running(sfn, slow_arn), "ExecutionDoesNotExist"))
    _shaped(slow_arn, execution_shape, "timed-out executionArn")
    slow = _finish(sfn, slow_arn, 90)
    assert slow["status"] == "FAILED", f"a call held past the timeout ended {slow['status']!r}"
    assert slow.get("error") == "States.Timeout", f"execution error was {slow.get('error')!r}"
    assert "output" not in slow, f"a timed-out execution reported output {slow.get('output')!r}"

    events = _history(sfn, slow_arn)
    types = [e["type"] for e in events]
    scheduled = [e for e in events if e["type"] == "LambdaFunctionScheduled"]
    assert len(scheduled) == 1, f"expected one LambdaFunctionScheduled, history types {types!r}"
    sched = scheduled[0]["lambdaFunctionScheduledEventDetails"]
    assert sched.get("timeoutInSeconds") == _TASK_TIMEOUT_S, (
        f"scheduled timeoutInSeconds was {sched.get('timeoutInSeconds')!r}")
    assert sched["resource"] == fn_arn, "the scheduled resource is not the function ARN the Task named"

    timed_out = [e for e in events if e["type"] == "LambdaFunctionTimedOut"]
    assert len(timed_out) == 1, f"expected one LambdaFunctionTimedOut, history types {types!r}"
    details = timed_out[0]["lambdaFunctionTimedOutEventDetails"]
    assert details == {"error": "States.Timeout"}, (
        f"LambdaFunctionTimedOut details were {details!r}, expected only error States.Timeout")
    started = [e for e in events if e["type"] == "LambdaFunctionStarted"]
    assert len(started) == 1, f"expected one LambdaFunctionStarted, history types {types!r}"
    assert timed_out[0]["previousEventId"] == started[0]["id"], (
        "LambdaFunctionTimedOut does not follow LambdaFunctionStarted")
    for absent in ("LambdaFunctionSucceeded", "LambdaFunctionFailed", "TaskTimedOut"):
        assert absent not in types, f"{absent} recorded beside the timeout: {types!r}"

    failed = [e for e in events if e["type"] == "ExecutionFailed"]
    assert len(failed) == 1 and failed[0]["executionFailedEventDetails"].get("error") == "States.Timeout", (
        f"ExecutionFailed events: {failed!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
