"""stop-execution-during-poll-loop-wait-aborts-before-the-next-function-call."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-execution-during-poll-loop-wait-aborts-before-the-next-function-call"
GROUP = "execution-lifecycle"
SERVICES = ["lambda", "stepfunctions"]

_PAUSE_S = 10
_ROUNDS = 2

_SOURCE = (
    "import time\n"
    "def handler(event, context):\n"
    "    if event.get('probe'):\n"
    "        return {}\n"
    "    calls = list(event.get('calls', []))\n"
    "    calls.append(time.time())\n"
    "    return {'count': len(calls), 'calls': calls}\n"
)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 40.0) -> None:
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _role(ctx, iam, service: str, statements: list | None) -> str:
    """A role ``service`` may assume, with an inline policy of ``statements`` when given."""
    name = ctx.unique_name("sim2real-loopstop-role-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"role Arn {arn!r} is not the ARN of a role named {name!r}"
    )
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="invoke",
                            PolicyDocument=json.dumps({"Version": "2012-10-17",
                                                       "Statement": statements}))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="invoke"), "NoSuchEntity"))
    return arn


def _function(ctx, lam, logs, role_arn: str) -> str:
    """The call-recording python3.12 function, created once its fresh role is assumable."""
    name = ctx.unique_name("sim2real-loopstop-fn-")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _SOURCE)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": buf.getvalue()}, Timeout=30, MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:lambda:{ctx.region}:{ctx.account}:function:{re.escape(name)}", arn
    ), f"FunctionArn {arn!r} is not the ARN of a function named {name!r}"
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _loop_states(fn_arn: str, prefix: str) -> dict:
    """Invoke -> Choice(count reached ? Succeed : Wait) -> back to Invoke."""
    return {
        f"{prefix}Invoke": {
            "Type": "Task", "Resource": "arn:aws:states:::lambda:invoke",
            "Parameters": {"FunctionName": fn_arn, "Payload.$": "$"},
            "ResultSelector": {"count.$": "$.Payload.count", "calls.$": "$.Payload.calls"},
            "Next": f"{prefix}Check",
        },
        f"{prefix}Check": {
            "Type": "Choice",
            "Choices": [{"Variable": "$.count", "NumericGreaterThanEquals": _ROUNDS,
                         "Next": f"{prefix}Done"}],
            "Default": f"{prefix}Pause",
        },
        f"{prefix}Pause": {"Type": "Wait", "Seconds": _PAUSE_S, "Next": f"{prefix}Invoke"},
        f"{prefix}Done": {"Type": "Succeed"},
    }


def _machine(ctx, sfn, definition: dict, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-loopstop-sm-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                             "StateMachineDoesNotExist"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:states:{ctx.region}:{ctx.account}:stateMachine:{re.escape(name)}", arn
    ), f"stateMachineArn {arn!r} is not the ARN of a machine named {name!r}"
    return arn


def _stop_unless_done(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _start(ctx, sfn, sm_arn: str, payload: dict) -> str:
    arn = sfn.start_execution(stateMachineArn=sm_arn, input=json.dumps(payload))["executionArn"]
    ctx.on_cleanup(_teardown(lambda: _stop_unless_done(sfn, arn), "ExecutionDoesNotExist"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:states:{ctx.region}:{ctx.account}:execution:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+",
        arn), f"executionArn {arn!r} is not an execution ARN"
    return arn


def _finish(sfn, arn: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {budget_s:.0f}s")
        time.sleep(2)


# Causes a just-created role gives until IAM has propagated it.
_PROPAGATION = ("not authorized to assume", "security token included in the request is invalid",
                "is not authorized to perform: lambda:InvokeFunction")


def _await_role_usable(ctx, sfn, fn_arn: str, role_arn: str) -> None:
    """Run a one-Task probe machine until the fresh role can invoke the function."""
    probe = _machine(ctx, sfn, {"StartAt": "Probe", "States": {"Probe": {
        "Type": "Task", "Resource": "arn:aws:states:::lambda:invoke",
        "Parameters": {"FunctionName": fn_arn, "Payload": {"probe": True}}, "End": True}}},
        role_arn)
    for attempt in range(8):
        done = _finish(sfn, _start(ctx, sfn, probe, {}), 60)
        if done["status"] == "SUCCEEDED":
            return
        cause = done.get("cause") or ""
        if not any(m in cause for m in _PROPAGATION) or attempt == 7:
            raise AssertionError(f"the probe run ended {done['status']!r}: {done.get('cause')!r}")
        time.sleep(min(2 ** attempt, 10))


def _events(sfn, arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return [e for page in pages for e in page["events"]]


def _types(sfn, arn: str) -> list:
    return [e["type"] for e in _events(sfn, arn)]


def _until(read, done, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} within {budget_s:.0f}s; last read {value!r}")
        time.sleep(1)


# timing:real-time — workflow: 10 s https://docs.aws.amazon.com/step-functions/latest/dg/state-wait.html
@tags("axis:negative-delivery", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """StopExecution during a poll loop's Wait ends the run ABORTED right after WaitStateEntered
    and the function is never called again, while an unstopped twin goes on to its next call.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_StopExecution.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    sfn = ctx.client("stepfunctions")

    fn_arn = _function(ctx, lam, logs, _role(ctx, iam, "lambda.amazonaws.com", None))
    sm_role = _role(ctx, iam, "states.amazonaws.com", [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}])
    _await_role_usable(ctx, sfn, fn_arn, sm_role)
    loop = _machine(ctx, sfn, {"StartAt": "Invoke", "States": _loop_states(fn_arn, "")}, sm_role)

    twin = _start(ctx, sfn, loop, {"calls": []})
    stopped = _start(ctx, sfn, loop, {"calls": []})
    _until(lambda: _types(sfn, stopped), lambda k: "WaitStateEntered" in k, 60,
           "the run to stop never entered its Wait")
    sfn.stop_execution(executionArn=stopped, error="Halted", cause="stopped during the wait")

    # The twin's first Wait-to-next-call is the latency L the stopped run is held against.
    began = time.monotonic()
    _until(lambda: _types(sfn, twin), lambda k: k.count("TaskScheduled") >= 2, 60,
           "the unstopped twin never made its second call")
    latency = time.monotonic() - began
    twin_final = _finish(sfn, twin, max(30.0, (ctx.time_left() or 900.0) - 90))
    assert twin_final["status"] == "SUCCEEDED" and json.loads(twin_final["output"])["count"] == _ROUNDS, (
        f"the unstopped twin must finish its {_ROUNDS} calls; got {twin_final['status']!r} "
        f"{twin_final.get('output')!r}"
    )

    desc = _finish(sfn, stopped, 30)
    assert (desc["status"], desc.get("error"), desc.get("cause")) == (
        "ABORTED", "Halted", "stopped during the wait"), (
        f"the stopped run must end ABORTED with the stop's error and cause; got "
        f"{(desc['status'], desc.get('error'), desc.get('cause'))!r}"
    )
    window = max(_PAUSE_S * 2.0, 3 * latency)
    deadline = time.monotonic() + window
    while True:
        kinds = _types(sfn, stopped)
        assert kinds.count("TaskScheduled") == 1, (
            f"after the stop the loop must not call its function again; history has "
            f"{kinds.count('TaskScheduled')} TaskScheduled"
        )
        if time.monotonic() >= deadline:
            break
        time.sleep(2)
    # The stopped Wait records no state-level event of its own: ExecutionAborted follows its entry.
    assert kinds[-2:] == ["WaitStateEntered", "ExecutionAborted"], (
        f"the stopped run's history must end WaitStateEntered, ExecutionAborted; tail {kinds[-4:]!r}"
    )
    assert "WaitStateExited" not in kinds, f"the aborted Wait must never exit; history {kinds!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
