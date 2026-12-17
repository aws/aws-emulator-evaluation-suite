"""choice-wait-poll-loop-spaces-function-calls-by-the-wait-flat-and-in-parallel."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "choice-wait-poll-loop-spaces-function-calls-by-the-wait-flat-and-in-parallel"
GROUP = "execution-lifecycle"
SERVICES = ["lambda", "stepfunctions"]

_PAUSE_S = 5
_ROUNDS = 3
# Slack for comparing the function's clock with the history's event clock.
_CLOCK_SLACK_S = 1.0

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
    name = ctx.unique_name("sim2real-pollloop-role-")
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
    name = ctx.unique_name("sim2real-pollloop-fn-")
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
    """Invoke -> Choice(count >= 3 ? Succeed : Wait 5 s) -> back to Invoke."""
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
    name = ctx.unique_name("sim2real-pollloop-sm-")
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


def _assert_loop(sfn, label: str, arn: str, desc: dict) -> None:
    assert desc["status"] == "SUCCEEDED", (
        f"{label}: the loop ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])
    calls = out.get("calls")
    assert out.get("count") == _ROUNDS and isinstance(calls, list) and len(calls) == _ROUNDS, (
        f"{label}: the loop must stop after the call that reports count {_ROUNDS}; output {out!r}"
    )
    gaps = [b - a for a, b in zip(calls, calls[1:])]
    assert all(g >= _PAUSE_S for g in gaps), (
        f"{label}: the function's own call times must be at least {_PAUSE_S}s apart; gaps {gaps!r}"
    )
    events = _events(sfn, arn)
    kinds = [e["type"] for e in events]
    scheduled = [e for e in events if e["type"] == "TaskScheduled"]
    finished = [e for e in events if e["type"] == "TaskSucceeded"]
    assert len(scheduled) == _ROUNDS and len(finished) == _ROUNDS, (
        f"{label}: history must hold {_ROUNDS} TaskScheduled and TaskSucceeded; got "
        f"{len(scheduled)} and {len(finished)}"
    )
    assert kinds.count("WaitStateExited") == _ROUNDS - 1, (
        f"{label}: the Wait must run {_ROUNDS - 1} times; history has "
        f"{kinds.count('WaitStateExited')} WaitStateExited"
    )
    for i, (s, f, t) in enumerate(zip(scheduled, finished, calls)):
        lo = s["timestamp"].timestamp() - _CLOCK_SLACK_S
        hi = f["timestamp"].timestamp() + _CLOCK_SLACK_S
        assert lo <= t <= hi, (
            f"{label}: call {i + 1} ran at {t:.3f}, outside its TaskScheduled..TaskSucceeded "
            f"window {lo + _CLOCK_SLACK_S:.3f}..{hi - _CLOCK_SLACK_S:.3f}"
        )
    sched_gaps = [(b["timestamp"] - a["timestamp"]).total_seconds()
                  for a, b in zip(scheduled, scheduled[1:])]
    assert all(g >= _PAUSE_S for g in sched_gaps), (
        f"{label}: TaskScheduled events must be at least {_PAUSE_S}s apart; gaps {sched_gaps!r}"
    )
    total = (events[-1]["timestamp"] - events[0]["timestamp"]).total_seconds()
    assert (kinds[0], kinds[-1]) == ("ExecutionStarted", "ExecutionSucceeded") and (
        total >= (_ROUNDS - 1) * _PAUSE_S), (
        f"{label}: the run must span at least {(_ROUNDS - 1) * _PAUSE_S}s from ExecutionStarted to "
        f"ExecutionSucceeded; first {kinds[0]!r}, last {kinds[-1]!r}, span {total:.3f}s"
    )


# timing:real-time — workflow: 10 s https://docs.aws.amazon.com/step-functions/latest/dg/state-wait.html
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data",
      "timing:real-time")
def run(ctx) -> None:
    """A lambda:invoke -> Choice -> Wait 5 s poll loop calls its function 3 times, at least 5 s
    apart and at the history's TaskScheduled times, then succeeds; likewise in a Parallel branch.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/state-choice.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    sfn = ctx.client("stepfunctions")

    fn_arn = _function(ctx, lam, logs, _role(ctx, iam, "lambda.amazonaws.com", None))
    sm_role = _role(ctx, iam, "states.amazonaws.com", [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}])
    _await_role_usable(ctx, sfn, fn_arn, sm_role)

    flat = _machine(ctx, sfn, {"StartAt": "Invoke", "States": _loop_states(fn_arn, "")}, sm_role)
    nested = _machine(ctx, sfn, {"StartAt": "Fan", "States": {"Fan": {
        "Type": "Parallel",
        "Branches": [{"StartAt": "BranchInvoke", "States": _loop_states(fn_arn, "Branch")}],
        "OutputPath": "$[0]", "End": True}}}, sm_role)

    runs = {"flat": _start(ctx, sfn, flat, {"calls": []}),
            "parallel": _start(ctx, sfn, nested, {"calls": []})}
    for label, arn in runs.items():
        _assert_loop(sfn, label, arn, _finish(sfn, arn, max(30.0, (ctx.time_left() or 900.0) - 60)))
    kinds = [e["type"] for e in _events(sfn, runs["parallel"])]
    assert kinds.count("ParallelStateSucceeded") == 1, (
        f"the nested loop must end through one ParallelStateSucceeded; history types {kinds!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
