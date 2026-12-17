"""delete-durable-execution-of-running-execution-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-durable-execution-of-running-execution-rejected"
GROUP = "durable-execution"
SERVICES = ["lambda"]

_HANDLER = '''
import json

from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration, WaitForCallbackConfig


def _publish(callback_id, callback_context):
    return None


@durable_execution
def handler(event, context: DurableContext):
    reply = context.wait_for_callback(
        _publish, name="approval",
        config=WaitForCallbackConfig(timeout=Duration.from_seconds(600)),
    )
    return {"order": event["order"], "reply": json.loads(reply)}
'''

_ASSUME_REFUSED = "The role defined for the function cannot be assumed by Lambda."
_TERMINAL = ("SUCCEEDED", "FAILED", "STOPPED", "TIMED_OUT")


def _seconds_left(ctx, cap_s: float) -> float:
    """``cap_s``, cut to what the runner still leaves this check minus a cleanup margin."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(5.0, min(cap_s, left - 90.0))


def _wait_for(ctx, read, ok, cap_s: float, what: str):
    """Read until ``ok`` holds for the value; raises naming the last value when time runs out."""
    deadline = time.monotonic() + _seconds_left(ctx, cap_s)
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(2)


def _undo(fn, *gone_codes: str):
    """A cleanup running ``fn``; only the resource's own not-found codes count as already gone."""
    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise
    return call


def _reap_log_group(logs, name: str, *, reads: int = 3, budget_s: float = 180.0) -> None:
    """Delete ``name`` until ``reads`` reads in a row find it absent; raises if it keeps returning."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while True:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
            if clean >= reads:
                return
        if time.monotonic() > deadline:
            raise AssertionError(f"log group kept reappearing for {budget_s}s")
        time.sleep(2)


def _execution_role(ctx, fn_name: str) -> str:
    """A role that may only checkpoint and read state for ``fn_name`` and write its logs."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ddx-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    function = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    logs = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn_name}:*"
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": [function, f"{function}:*"],
         "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"]},
        {"Effect": "Allow", "Resource": logs,
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="checkpoint", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName="checkpoint"),
                         "NoSuchEntity"))
    return arn


def _durable_function(ctx, lam, fn_name: str, role_arn: str) -> None:
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _HANDLER)
    ctx.on_cleanup(lambda: _reap_log_group(ctx.client("logs"), f"/aws/lambda/{fn_name}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn_name, Runtime="python3.13", Role=role_arn,
                Handler="main.handler", Code={"ZipFile": archive.getvalue()},
                Timeout=30, MemorySize=256, Tags={"sim2real": CHECK},
                DurableConfig={"ExecutionTimeout": 900, "RetentionPeriodInDays": 1},
            )
            break
        except ClientError as exc:
            # A just-created role becomes assumable by Lambda a few seconds later.
            if exc.response["Error"]["Message"] != _ASSUME_REFUSED or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_undo(lambda: lam.delete_function(FunctionName=fn_name),
                         "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _events(lam, arn: str) -> list:
    out, marker = [], None
    while True:
        args = {"DurableExecutionArn": arn, "IncludeExecutionData": True, "MaxItems": 1000}
        if marker:
            args["Marker"] = marker
        page = lam.get_durable_execution_history(**args)
        out.extend(page["Events"])
        marker = page.get("NextMarker")
        if not marker:
            return out


def _events_or_none(lam, arn: str):
    try:
        return _events(lam, arn)
    except ClientError as exc:
        # An accepted asynchronous invoke becomes readable a moment later.
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _kinds(events) -> list:
    return [e["EventType"] for e in events or []]


def _status(lam, arn: str) -> str:
    return lam.get_durable_execution(DurableExecutionArn=arn)["Status"]


def _stop_if_open(lam, arn: str) -> None:
    """Stop the execution unless it already ended, then wait for a terminal status."""
    if _status(lam, arn) not in _TERMINAL:
        lam.stop_durable_execution(DurableExecutionArn=arn)
    deadline = time.monotonic() + 60
    while True:
        if _status(lam, arn) in _TERMINAL:
            return
        if time.monotonic() > deadline:
            raise AssertionError("the execution did not reach a terminal status after the stop")
        time.sleep(2)


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _delete_when_settled(lam, arn: str) -> dict:
    """DeleteDurableExecution, retried while a just-stopped execution still reads as open."""
    for attempt in range(10):
        try:
            return lam.delete_durable_execution(DurableExecutionArn=arn)
        except ClientError as exc:
            # The terminal status reaches the delete path eventually.
            if exc.response["Error"]["Code"] != "ResourceConflictException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _gone(lam, arn: str):
    try:
        return lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """DeleteDurableExecution refuses an execution that is still running and leaves it intact;
    once stopped, the delete removes it and its history, and its name starts a new execution.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-delete.html
    """
    lam = ctx.client("lambda")
    fn_name = ctx.unique_name("sim2real-ddx-fn-")
    _durable_function(ctx, lam, fn_name, _execution_role(ctx, fn_name))
    run_name = ctx.unique_name("order-")

    started = lam.invoke(FunctionName=fn_name, Qualifier="$LATEST", InvocationType="Event",
                         DurableExecutionName=run_name, Payload=json.dumps({"order": "C-9"}).encode())
    assert started["StatusCode"] == 202, f"asynchronous invoke answered {started['StatusCode']!r}"
    arn = started["DurableExecutionArn"]
    ctx.on_cleanup(_undo(lambda: _stop_if_open(lam, arn), "ResourceNotFoundException"))
    _wait_for(ctx, lambda: _events_or_none(lam, arn),
              lambda ev: "CallbackStarted" in _kinds(ev), 120, "the callback wait")

    got = _refusal(lambda: lam.delete_durable_execution(DurableExecutionArn=arn))
    assert got == ("ResourceConflictException",
                   "Durable Execution is not in a terminal state and cannot be deleted."), (
        f"delete of a running execution: {got!r}")
    assert _status(lam, arn) == "RUNNING", f"after the refused delete it reads {_status(lam, arn)!r}"
    assert "CallbackStarted" in _kinds(_events(lam, arn)), "the refused delete removed history"

    lam.stop_durable_execution(DurableExecutionArn=arn)
    _wait_for(ctx, lambda: _status(lam, arn), lambda s: s == "STOPPED", 60, "status STOPPED")
    accepted = _delete_when_settled(lam, arn)
    assert "DeletionRequestTimestamp" in accepted, f"the delete answered {sorted(accepted)!r}"
    _wait_for(ctx, lambda: _gone(lam, arn), lambda s: s is None, 120, "the execution to be gone")
    after = _refusal(lambda: _events(lam, arn))
    assert after == ("ResourceNotFoundException", "Durable Execution does not exist"), f"history of the deleted execution: {after!r}"
    again = _refusal(lambda: lam.delete_durable_execution(DurableExecutionArn=arn))
    assert again == ("ResourceNotFoundException", "Durable Execution does not exist"), f"a second delete answered {again!r}"

    reused = lam.invoke(FunctionName=fn_name, Qualifier="$LATEST", InvocationType="Event",
                        DurableExecutionName=run_name, Payload=json.dumps({"order": "C-10"}).encode())
    assert reused["StatusCode"] == 202, f"the reused name's invoke answered {reused['StatusCode']!r}"
    assert reused["DurableExecutionArn"] == arn, "the reused name minted a different execution ARN"
    events = _wait_for(ctx, lambda: _events_or_none(lam, arn),
                       lambda ev: "CallbackStarted" in _kinds(ev), 120, "the new execution's wait")
    begun = [e for e in events if e["EventType"] == "ExecutionStarted"]
    assert len(begun) == 1, f"the new execution's history holds {len(begun)} ExecutionStarted events"
    assert json.loads(begun[0]["ExecutionStartedDetails"]["Input"]["Payload"]) == {"order": "C-10"}, (
        "the new execution under the reused name does not carry its own input")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
