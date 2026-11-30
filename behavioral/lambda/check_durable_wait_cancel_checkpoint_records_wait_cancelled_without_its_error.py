"""durable-wait-cancel-checkpoint-records-wait-cancelled-without-its-error."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-wait-cancel-checkpoint-records-wait-cancelled-without-its-error"
GROUP = "state-machine"
SERVICES = ["lambda"]

_HOLD_S = 600
_CANCEL_TYPE = "OrderWithdrawn"
_CANCEL_MESSAGE = "the customer withdrew the order during the cooling-off period"
_TERMINAL = ("SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED")

# The handler speaks the durable invocation protocol itself: it fails a step with an error, then
# checkpoints a wait, cancels it with the same error, and reports each status as its result.
_SOURCE = '''
import json

import boto3

_lambda = boto3.client("lambda")


def _status(state, op_id):
    return next((op["Status"] for op in state["Operations"] if op["Id"] == op_id), None)


def handler(event, context):
    arn = event["DurableExecutionArn"]
    error = {"ErrorType": CANCEL_TYPE, "ErrorMessage": CANCEL_MESSAGE}
    step = _lambda.checkpoint_durable_execution(
        DurableExecutionArn=arn, CheckpointToken=event["CheckpointToken"],
        Updates=[{"Id": "screening-1", "Name": "screening", "Type": "STEP", "Action": "START"}],
    )
    failed = _lambda.checkpoint_durable_execution(
        DurableExecutionArn=arn, CheckpointToken=step["CheckpointToken"],
        Updates=[{"Id": "screening-1", "Name": "screening", "Type": "STEP", "Action": "FAIL",
                  "Error": error}],
    )
    begun = _lambda.checkpoint_durable_execution(
        DurableExecutionArn=arn, CheckpointToken=failed["CheckpointToken"],
        Updates=[{"Id": "cooling-off-1", "Name": "cooling-off", "Type": "WAIT", "Action": "START",
                  "WaitOptions": {"WaitSeconds": HOLD_S}}],
    )
    ended = _lambda.checkpoint_durable_execution(
        DurableExecutionArn=arn, CheckpointToken=begun["CheckpointToken"],
        Updates=[{"Id": "cooling-off-1", "Name": "cooling-off", "Type": "WAIT", "Action": "CANCEL",
                  "Error": error}],
    )
    report = {"step": _status(failed["NewExecutionState"], "screening-1"),
              "after_start": _status(begun["NewExecutionState"], "cooling-off-1"),
              "after_cancel": _status(ended["NewExecutionState"], "cooling-off-1")}
    return {"Status": "SUCCEEDED", "Result": json.dumps(report)}
'''.replace("HOLD_S", str(_HOLD_S)).replace("CANCEL_TYPE", repr(_CANCEL_TYPE)).replace(
    "CANCEL_MESSAGE", repr(_CANCEL_MESSAGE))


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx: Any) -> None:
    """A wait cancelled through a CANCEL checkpoint that carries an error reads CANCELLED, is recorded
    once as WaitCancelled under its own id and name with empty details, and never succeeds, while a
    step failed through a FAIL checkpoint with the same error records that error as StepFailed.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    prefix = ctx.unique_name("sim2real-dwcc-")
    role_arn = _make_role(ctx, prefix)

    fn = f"{prefix}-fn"
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _make_durable_function(ctx, lam, fn, role_arn)
    ctx.on_cleanup(lambda: _settle_executions(lam, fn))

    run_name = ctx.unique_name("cancel-")
    started = lam.invoke(
        FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
        DurableExecutionName=run_name, Payload=b"{}",
    )
    assert started["StatusCode"] == 202, f"async durable invoke answered {started['StatusCode']!r}"
    arn = started["DurableExecutionArn"]
    _assert_execution_arn(ctx, arn, fn, run_name)

    final = _poll(
        lambda: _execution_once_visible(lam, arn),
        lambda e: e is not None and e["Status"] in _TERMINAL,
        budget_s=max(30.0, _time_left(ctx) - 90.0),
    )
    assert final["Status"] == "SUCCEEDED", (
        f"the handler returns after the cancel, expected SUCCEEDED, got {final['Status']!r} "
        f"with {final.get('Error')!r}"
    )
    detail = lam.get_durable_execution(DurableExecutionArn=arn, IncludeExecutionData=True)
    report = json.loads(detail["Result"])
    assert report == {"step": "FAILED", "after_start": "STARTED", "after_cancel": "CANCELLED"}, (
        f"the step should read FAILED and the wait STARTED then CANCELLED, got {report!r}"
    )

    events = _history(lam, arn)
    kinds = [e["EventType"] for e in events]
    waits = [e for e in events if e["EventType"].startswith("Wait")]
    assert [e["EventType"] for e in waits] == ["WaitStarted", "WaitCancelled"], (
        f"the wait should start and then be cancelled, got {kinds!r}"
    )
    cancelled = waits[1]
    assert (cancelled.get("Id"), cancelled.get("Name")) == ("cooling-off-1", "cooling-off"), (
        f"WaitCancelled should keep the wait's id and name, got {cancelled.get('Id')!r}, "
        f"{cancelled.get('Name')!r}"
    )
    expected_error = {"ErrorType": _CANCEL_TYPE, "ErrorMessage": _CANCEL_MESSAGE}
    step_failed = [e for e in events if e["EventType"] == "StepFailed"]
    assert [(e.get("Id"), e.get("Name")) for e in step_failed] == [("screening-1", "screening")], (
        f"the failed step should be recorded once as StepFailed, got {kinds!r}"
    )
    step_error = step_failed[0]["StepFailedDetails"]["Error"]
    assert step_error.get("Payload") == expected_error, (
        f"StepFailed should carry the FAIL checkpoint's error {expected_error!r}, got {step_error!r}"
    )
    details = cancelled["WaitCancelledDetails"]
    assert details == {}, (
        f"a wait cancelled by a CANCEL checkpoint records empty details, got {details!r}"
    )
    assert "WaitSucceeded" not in kinds and kinds[-1] == "ExecutionSucceeded", (
        f"a cancelled wait never completes and the handler's return ends the execution, got {kinds!r}"
    )
    done = events[-1]["ExecutionSucceededDetails"]["Result"]
    assert json.loads(done["Payload"]) == report, (
        f"ExecutionSucceeded should carry the handler's result {report!r}, got {done!r}"
    )


def _execution_once_visible(lam, arn: str):
    """The execution, or None while a just-started one is not yet readable."""
    try:
        return lam.get_durable_execution(DurableExecutionArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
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
    """An execution role that may checkpoint only this check's own function."""
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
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
    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
            "Resource": f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{prefix}-*",
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="durable-state", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="durable-state"), "NoSuchEntity"
    ))
    return arn


def _make_durable_function(ctx: Any, lam, name: str, role_arn: str) -> None:
    """Create the durable function, retrying while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip(_SOURCE)}, Timeout=30, MemorySize=256,
                DurableConfig={"ExecutionTimeout": 900, "RetentionPeriodInDays": 1},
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


def _settle_executions(lam, function_name: str) -> None:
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
