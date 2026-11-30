"""durable-stopping-a-chained-child-records-chained-invoke-stopped."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-stopping-a-chained-child-records-chained-invoke-stopped"
GROUP = "state-machine"
SERVICES = ["lambda"]

_CHILD_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration


@durable_execution
def handler(event, context: DurableContext):
    hold = int(event.get("hold", 0))
    if hold:
        context.wait(Duration.from_seconds(hold), name="hold")
    return {"leg": event.get("leg"), "finished": True}
'''

_PARENT_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution


@durable_execution
def handler(event, context: DurableContext):
    target = event["target"]
    quick = context.invoke(target, {"leg": "quick", "hold": 0}, name="quick-leg")
    held = context.invoke(target, {"leg": "held", "hold": event["hold"]}, name="held-leg")
    return {"quick": quick, "held": held}
'''

_CHILD_HOLD_S = 600
_STOP_TYPE = "ShipmentRecalled"
_STOP_MESSAGE = "the warehouse recalled the shipment before dispatch"
_TERMINAL = ("SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED")


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx: Any) -> None:
    """Stopping the durable child a chained invoke waits on ends the child STOPPED and records
    ChainedInvokeStopped in the caller's history carrying the stop's error; a quick call succeeded.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    prefix = ctx.unique_name("sim2real-dcist-")
    role_arn = _make_role(ctx, prefix)

    child = f"{prefix}-child"
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{child}"))
    _make_durable_function(ctx, lam, child, role_arn, _CHILD_SOURCE, 900)
    ctx.on_cleanup(lambda: _settle_executions(ctx, lam, child))

    parent = f"{prefix}-parent"
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{parent}"))
    _make_durable_function(ctx, lam, parent, role_arn, _PARENT_SOURCE, 900)
    ctx.on_cleanup(lambda: _settle_executions(ctx, lam, parent))

    run_name = ctx.unique_name("run-")
    started = lam.invoke(
        FunctionName=parent, Qualifier="$LATEST", InvocationType="Event",
        DurableExecutionName=run_name,
        Payload=json.dumps({"target": f"{child}:$LATEST", "hold": _CHILD_HOLD_S}).encode(),
    )
    assert started["StatusCode"] == 202, f"async durable invoke answered {started['StatusCode']!r}"
    execution_arn = started["DurableExecutionArn"]
    _assert_execution_arn(ctx, execution_arn, parent, run_name)

    held_start = _poll(
        lambda: _held_leg_start(lam, execution_arn),
        lambda e: e is not None,
        budget_s=max(60.0, min(240.0, _time_left(ctx) - 180.0)),
    )
    child_arn = held_start["ChainedInvokeStartedDetails"]["DurableExecutionArn"]
    _assert_execution_arn(ctx, child_arn, child)
    _poll(
        lambda: _history_once_visible(lam, child_arn),
        lambda evs: any(e["EventType"] == "WaitStarted" for e in evs),
        budget_s=60.0,
    )
    lam.stop_durable_execution(
        DurableExecutionArn=child_arn, Error={"ErrorType": _STOP_TYPE, "ErrorMessage": _STOP_MESSAGE}
    )

    _poll(
        lambda: lam.get_durable_execution(DurableExecutionArn=execution_arn),
        lambda e: e["Status"] in _TERMINAL,
        budget_s=max(60.0, _time_left(ctx) - 120.0),
    )
    child_final = lam.get_durable_execution(DurableExecutionArn=child_arn)
    assert child_final["Status"] == "STOPPED", (
        f"the stopped child execution should be STOPPED, got {child_final['Status']!r}"
    )
    detail = lam.get_durable_execution(DurableExecutionArn=execution_arn, IncludeExecutionData=True)
    assert detail["Status"] == "FAILED", (
        f"an uncaught stopped chained invoke fails the caller, got {detail['Status']!r} "
        f"with {detail.get('Error')!r}"
    )

    events = _history(lam, execution_arn)
    kinds = [e["EventType"] for e in events]
    by_name: dict[str, list[str]] = {}
    for e in events:
        if e["EventType"].startswith("ChainedInvoke"):
            by_name.setdefault(e.get("Name", ""), []).append(e["EventType"])
    assert by_name.get("quick-leg") == ["ChainedInvokeStarted", "ChainedInvokeSucceeded"], (
        f"the quick leg should start and succeed, got {by_name.get('quick-leg')!r}; all {kinds!r}"
    )
    assert by_name.get("held-leg") == ["ChainedInvokeStarted", "ChainedInvokeStopped"], (
        f"the held leg should start and be stopped, got {by_name.get('held-leg')!r}; all {kinds!r}"
    )
    stopped = next(
        e for e in events if e["EventType"] == "ChainedInvokeStopped" and e.get("Name") == "held-leg"
    )
    error = stopped["ChainedInvokeStoppedDetails"]["Error"]
    expected = {"ErrorType": _STOP_TYPE, "ErrorMessage": _STOP_MESSAGE}
    assert error.get("Payload") == expected, (
        f"ChainedInvokeStoppedDetails.Error should carry the child's stop error {expected!r}, "
        f"got {error!r}"
    )
    assert error.get("Truncated") is False, f"a short error is not truncated, got {error!r}"
    assert kinds[-1] == "ExecutionFailed", f"the uncaught stop ends the caller, got {kinds!r}"


def _held_leg_start(lam, execution_arn: str):
    """The held leg's ChainedInvokeStarted event once the caller has recorded it."""
    for e in _history_once_visible(lam, execution_arn):
        if e["EventType"] == "ChainedInvokeStarted" and e.get("Name") == "held-leg":
            return e
    return None


def _history_once_visible(lam, execution_arn: str) -> list[dict]:
    """The history, or no events while a just-started execution is not yet readable."""
    try:
        return _history(lam, execution_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, done, *, budget_s: float, every_s: float = 2.0):
    """Read until ``done`` holds; raise with the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"condition not reached in {budget_s:.0f}s; last read {last!r}")
        time.sleep(every_s)


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
    """Delete ``name`` until several reads in a row find it absent; a late flush can recreate it."""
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
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _make_role(ctx: Any, prefix: str) -> str:
    """An execution role that may checkpoint and chain-invoke only this check's functions."""
    iam = ctx.client("iam")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    name = f"{prefix}-role"
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    functions = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{prefix}-*"
    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState",
                       "lambda:InvokeFunction"],
            "Resource": functions,
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="durable-chain", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="durable-chain"), "NoSuchEntity"
    ))
    return arn


def _make_durable_function(ctx: Any, lam, name: str, role_arn: str, source: str,
                           execution_timeout_s: int) -> None:
    """Create a durable Python function, retrying while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip(source)}, Timeout=30, MemorySize=256,
                DurableConfig={"ExecutionTimeout": execution_timeout_s, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            role_not_ready = (exc.response["Error"]["Code"] == "InvalidParameterValueException"
                              and "cannot be assumed" in exc.response["Error"]["Message"])
            if not role_not_ready or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    state = _poll(lambda: lam.get_function_configuration(FunctionName=name),
                  lambda c: c["State"] in ("Active", "Failed"), budget_s=120.0)
    assert state["State"] == "Active", f"{name} became {state['State']!r}: {state.get('StateReason')!r}"


def _list_executions(lam, function_name: str) -> list[dict]:
    found, marker = [], None
    while True:
        kwargs = {"FunctionName": function_name, "Qualifier": "$LATEST"}
        if marker:
            kwargs["Marker"] = marker
        page = lam.list_durable_executions_by_function(**kwargs)
        found.extend(page.get("DurableExecutions", []))
        marker = page.get("NextMarker")
        if not marker:
            return found


def _settle_executions(ctx: Any, lam, function_name: str) -> None:
    """Stop any execution still running, then wait until all have ended, before the delete."""
    try:
        running = [x for x in _list_executions(lam, function_name) if x["Status"] == "RUNNING"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for x in running:
        lam.stop_durable_execution(DurableExecutionArn=x["DurableExecutionArn"])
    _poll(lambda: _list_executions(lam, function_name),
          lambda xs: all(x["Status"] in _TERMINAL for x in xs), budget_s=60.0)


def _history(lam, execution_arn: str) -> list[dict]:
    events, marker = [], None
    while True:
        kwargs = {"DurableExecutionArn": execution_arn, "IncludeExecutionData": True}
        if marker:
            kwargs["Marker"] = marker
        page = lam.get_durable_execution_history(**kwargs)
        events.extend(page["Events"])
        marker = page.get("NextMarker")
        if not marker:
            return events


def _assert_execution_arn(ctx: Any, arn: str, function: str, run_name: str | None = None) -> None:
    """A durable execution ARN names this Region, account and function at $LATEST, then the run."""
    run = re.escape(run_name) if run_name else "[a-zA-Z0-9_-]+"
    shape = (rf"arn:[a-z-]+:lambda:{re.escape(ctx.region)}:{ctx.account}:function:"
             rf"{re.escape(function)}:\$LATEST/durable-execution/{run}/[a-zA-Z0-9_-]+")
    assert re.fullmatch(shape, arn), f"DurableExecutionArn should match {shape!r}, got {arn!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
