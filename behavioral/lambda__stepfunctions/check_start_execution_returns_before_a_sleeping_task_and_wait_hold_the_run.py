"""start-execution-returns-before-a-sleeping-task-and-wait-hold-the-run."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-execution-returns-before-a-sleeping-task-and-wait-hold-the-run"
GROUP = "execution-lifecycle"
SERVICES = ["lambda", "stepfunctions"]

_TASK_SLEEP_S = 8
_WAIT_S = 5
_MIN_RUN_S = 2 * _TASK_SLEEP_S + _WAIT_S

_SOURCE = (
    "import time\n"
    "def handler(event, context):\n"
    "    if event.get('probe'):\n"
    "        return {}\n"
    f"    time.sleep({_TASK_SLEEP_S})\n"
    "    return {'round': event.get('round', 0) + 1}\n"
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
    name = ctx.unique_name("sim2real-sfnwait-role-")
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


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _SOURCE)
    return buf.getvalue()


def _function(ctx, lam, logs, role_arn: str) -> str:
    """The sleeping python3.12 function, created once its fresh role is assumable."""
    name = ctx.unique_name("sim2real-sfnwait-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": _zip()}, Timeout=30, MemorySize=128, Tags={"sim2real": CHECK},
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


def _machine(ctx, sfn, definition: str, role_arn: str) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-sfnwait-sm-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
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
    return name, arn


# Causes a just-created role gives until IAM has propagated it.
_PROPAGATION = ("not authorized to assume", "security token included in the request is invalid",
                "is not authorized to perform: lambda:InvokeFunction")


def _await_role_usable(ctx, sfn, fn_arn: str, role_arn: str) -> None:
    """Run a one-Task probe machine until the fresh role can invoke the function."""
    _, probe_arn = _machine(ctx, sfn, json.dumps({
        "StartAt": "Probe", "States": {"Probe": {"Type": "Task", "Resource": fn_arn, "End": True}},
    }), role_arn)
    for attempt in range(8):
        arn = sfn.start_execution(stateMachineArn=probe_arn,
                                  input=json.dumps({"probe": True}))["executionArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: _stop_unless_done(sfn, a), "ExecutionDoesNotExist"))
        assert re.fullmatch(rf"arn:aws[a-z-]*:states:{ctx.region}:{ctx.account}:execution:"
                            rf"[A-Za-z0-9_-]+:[A-Za-z0-9_-]+", arn), f"executionArn {arn!r} malformed"
        done = _poll(lambda a=arn: sfn.describe_execution(executionArn=a),
                     lambda d: d["status"] != "RUNNING", 60, "the probe run did not finish")
        if done["status"] == "SUCCEEDED":
            return
        cause = done.get("cause") or ""
        if not any(m in cause for m in _PROPAGATION) or attempt == 7:
            raise AssertionError(f"the probe run ended {done['status']!r}: {done.get('cause')!r}")
        time.sleep(min(2 ** attempt, 10))


def _stop_unless_done(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _poll(read, done, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _history(sfn, arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return [e for page in pages for e in page["events"]]


def _gap(later, earlier) -> float:
    return (later["timestamp"] - earlier["timestamp"]).total_seconds()


# timing:real-time — workflow: 21 s https://docs.aws.amazon.com/step-functions/latest/dg/state-wait.html
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data",
      "timing:real-time")
def run(ctx) -> None:
    """StartExecution answers while an 8 s Task runs; the run stays RUNNING, the Wait holds 5 s,
    the second Task follows it, and the run succeeds no sooner than the 21 s its states take.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_StartExecution.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    sfn = ctx.client("stepfunctions")

    fn_arn = _function(ctx, lam, logs, _role(ctx, iam, "lambda.amazonaws.com", None))
    sm_role = _role(ctx, iam, "states.amazonaws.com", [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}])
    _await_role_usable(ctx, sfn, fn_arn, sm_role)
    sm_name, sm_arn = _machine(ctx, sfn, json.dumps({
        "StartAt": "First",
        "States": {
            "First": {"Type": "Task", "Resource": fn_arn, "Next": "Hold"},
            "Hold": {"Type": "Wait", "Seconds": _WAIT_S, "Next": "Second"},
            "Second": {"Type": "Task", "Resource": fn_arn, "End": True},
        },
    }), sm_role)

    exec_name = ctx.unique_name("sim2real-run-")
    started = sfn.start_execution(stateMachineArn=sm_arn, name=exec_name,
                                  input=json.dumps({"round": 0}))
    exec_arn = started["executionArn"]
    ctx.on_cleanup(_teardown(lambda: _stop_unless_done(sfn, exec_arn), "ExecutionDoesNotExist"))

    assert re.fullmatch(
        rf"arn:aws[a-z-]*:states:{ctx.region}:{ctx.account}:execution:{re.escape(sm_name)}:"
        rf"{re.escape(exec_name)}", exec_arn), f"executionArn {exec_arn!r} has the wrong shape"
    assert hasattr(started.get("startDate"), "timestamp"), (
        f"StartExecution must return a startDate timestamp; got {started.get('startDate')!r}"
    )

    # The first Task alone sleeps 8 s, so the run cannot be terminal at this read.
    status = sfn.describe_execution(executionArn=exec_arn)["status"]
    assert status == "RUNNING", f"DescribeExecution right after the start read {status!r}"
    _poll(lambda: {e["executionArn"] for page in sfn.get_paginator("list_executions").paginate(
                   stateMachineArn=sm_arn, statusFilter="RUNNING") for e in page["executions"]},
          lambda arns: exec_arn in arns, 15, "ListExecutions(RUNNING) did not list the run")

    final = _poll(lambda: sfn.describe_execution(executionArn=exec_arn),
                  lambda d: d["status"] != "RUNNING", max(30.0, (ctx.time_left() or 900.0) - 60),
                  "the execution did not leave RUNNING")
    assert final["status"] == "SUCCEEDED", (
        f"the run ended {final['status']!r}: {final.get('error')!r} {final.get('cause')!r}"
    )
    assert json.loads(final["output"]) == {"round": 2}, (
        f"the second Task must return round 2 after the first returned round 1; "
        f"got {final.get('output')!r}"
    )

    events = _history(sfn, exec_arn)
    by_type: dict = {}
    for e in events:
        by_type.setdefault(e["type"], []).append(e)
    fn_started = by_type.get("LambdaFunctionStarted", [])
    fn_done = by_type.get("LambdaFunctionSucceeded", [])
    assert len(fn_started) == 2 and len(fn_done) == 2, (
        f"two function runs expected; history has {len(fn_started)} started, "
        f"{len(fn_done)} succeeded"
    )
    first_run = _gap(fn_done[0], fn_started[0])
    assert first_run >= _TASK_SLEEP_S, (
        f"the first Task succeeded {first_run:.3f}s after it started, before its 8 s sleep ended"
    )
    entered, exited = by_type["WaitStateEntered"][0], by_type["WaitStateExited"][0]
    held = _gap(exited, entered)
    assert held >= _WAIT_S, f"the Wait state was left {held:.3f}s after entering, under 5 s"
    task_entered = by_type["TaskStateEntered"]
    assert len(task_entered) == 2 and task_entered[1]["id"] > exited["id"] and (
        _gap(task_entered[1], exited) >= 0), (
        f"the second TaskStateEntered (id {task_entered[-1]['id']}) must follow WaitStateExited "
        f"(id {exited['id']})"
    )
    total = _gap(by_type["ExecutionSucceeded"][0], by_type["ExecutionStarted"][0])
    assert total >= _MIN_RUN_S, (
        f"ExecutionSucceeded came {total:.3f}s after ExecutionStarted, under the {_MIN_RUN_S}s "
        f"the two Tasks and the Wait take"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
