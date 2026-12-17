"""durable-execution-delete-while-running-rejected-then-gone-after-stop."""
from __future__ import annotations

import io
import json
import time
import zipfile
from datetime import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-execution-delete-while-running-rejected-then-gone-after-stop"
GROUP = "durable-executions"
SERVICES = ["lambda"]

# The handler parks on one callback that nobody answers, so the execution stays RUNNING.
_HANDLER = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration, WaitForCallbackConfig


def _noop(callback_id, callback_context):
    return None


@durable_execution
def handler(event, context: DurableContext):
    reply = context.wait_for_callback(
        _noop, name="hold",
        config=WaitForCallbackConfig(timeout=Duration.from_seconds(600)),
    )
    return {"reply": reply}
'''

_TERMINAL = {"SUCCEEDED", "FAILED", "STOPPED", "TIMED_OUT"}
_ASSUME_NOT_READY = "The role defined for the function cannot be assumed by Lambda."


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 10, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _wait_for(ctx, probe, what: str, cap_s: float = 180.0):
    """Poll ``probe`` until it returns something truthy; raise naming ``what`` at the deadline."""
    left = ctx.time_left()
    limit = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    end = time.monotonic() + limit
    last = None
    while time.monotonic() < end:
        last = probe()
        if last:
            return last
        time.sleep(2)
    raise AssertionError(f"timed out waiting for {what}; last observation {last!r}")


def _refusal(call) -> tuple:
    """``(code, message)`` of the error ``call`` raises; a success raises AssertionError."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to fail but returned {out!r}")


def _durable_function(ctx, lam, name: str) -> None:
    """A durable Python function whose role may checkpoint it and write its logs, nothing more."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-ddel-r-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{name}"
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
         "Resource": [fn_arn, f"{fn_arn}:*"]},
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{name}:*"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="checkpoint", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="checkpoint"), "NoSuchEntity"))

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _HANDLER)
    ctx.on_cleanup(lambda: _reap_log_group(ctx.client("logs"), f"/aws/lambda/{name}"))
    delay = 1.0
    for attempt in range(1, 11):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="main.handler",
                Code={"ZipFile": archive.getvalue()}, Timeout=30, MemorySize=128,
                DurableConfig={"ExecutionTimeout": 900, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM has propagated it.
            if exc.response["Error"]["Message"] != _ASSUME_NOT_READY or attempt == 10:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 10.0)
    ctx.on_cleanup(lambda: _delete_function(lam, name))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _status_of(lam, arn: str):
    """The execution's status, or None while it is not readable."""
    try:
        return lam.get_durable_execution(DurableExecutionArn=arn, IncludeExecutionData=False)["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _delete_function(lam, name: str, reads: int = 30) -> None:
    """Delete the function, then poll until GetFunction no longer finds it."""
    try:
        lam.delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for _ in range(reads):
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(1)
    raise AssertionError(f"the deleted function still answered GetFunction after {reads} reads")


def _stop_and_settle(lam, arn: str) -> None:
    """Stop the execution if it is open, then wait until it is terminal or gone."""
    status = _status_of(lam, arn)
    if status is not None and status not in _TERMINAL and status != "DELETING":
        lam.stop_durable_execution(DurableExecutionArn=arn)
    for _ in range(30):
        status = _status_of(lam, arn)
        if status is None or status in _TERMINAL:
            return
        time.sleep(2)
    raise AssertionError(f"the execution still read {status!r} after 30 cleanup reads")


def _callback_started(lam, arn: str) -> bool:
    try:
        events = lam.get_durable_execution_history(DurableExecutionArn=arn, MaxItems=100)["Events"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return False
        raise
    return any(e["EventType"] == "CallbackStarted" for e in events)


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A durable execution that is still running cannot be deleted; once stopped, the delete
    succeeds and every later read, history read and repeat delete of it answers not-found.
    """
    lam = ctx.client("lambda")
    fn = ctx.unique_name("sim2real-ddel-")
    _durable_function(ctx, lam, fn)

    started = lam.invoke(
        FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
        DurableExecutionName=ctx.unique_name("ddel-x-"), Payload=b"{}",
    )
    assert started["StatusCode"] == 202, f"durable async invoke answered {started['StatusCode']!r}"
    arn = started["DurableExecutionArn"]
    ctx.on_cleanup(lambda: _stop_and_settle(lam, arn))
    _wait_for(ctx, lambda: _callback_started(lam, arn), "the execution to park on its callback")
    assert _status_of(lam, arn) == "RUNNING", f"parked execution reads {_status_of(lam, arn)!r}"

    got = _refusal(lambda: lam.delete_durable_execution(DurableExecutionArn=arn))
    want = ("ResourceConflictException",
            "Durable Execution is not in a terminal state and cannot be deleted.")
    assert got == want, f"deleting a RUNNING execution answered {got!r}, expected {want!r}"
    after = lam.get_durable_execution(DurableExecutionArn=arn, IncludeExecutionData=False)
    assert after["Status"] == "RUNNING", f"the refused delete left status {after['Status']!r}"
    assert after["DurableExecutionArn"] == arn, "GetDurableExecution named another execution"

    lam.stop_durable_execution(DurableExecutionArn=arn)
    _wait_for(ctx, lambda: _status_of(lam, arn) == "STOPPED", "the execution to reach STOPPED")

    # A just-finished execution can still answer ResourceConflictException for a moment.
    accepted = None
    pause = 1.0
    for attempt in range(1, 11):
        try:
            accepted = lam.delete_durable_execution(DurableExecutionArn=arn)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceConflictException" or attempt == 10:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 10.0)
    stamp = accepted.get("DeletionRequestTimestamp")
    assert isinstance(stamp, datetime), f"DeletionRequestTimestamp read {stamp!r}"

    _wait_for(ctx, lambda: _status_of(lam, arn) is None, "the deleted execution to disappear")
    missing = ("ResourceNotFoundException", "Durable Execution does not exist")
    gone = _refusal(lambda: lam.get_durable_execution(DurableExecutionArn=arn))
    assert gone == missing, f"reading the deleted execution gave {gone!r}, expected {missing!r}"
    history = _refusal(lambda: lam.get_durable_execution_history(DurableExecutionArn=arn))
    assert history == missing, f"its history read gave {history!r}, expected {missing!r}"
    again = _refusal(lambda: lam.delete_durable_execution(DurableExecutionArn=arn))
    assert again == missing, f"deleting it again gave {again!r}, expected {missing!r}"

    # The function's delete completes in the background; its log group is reaped only after it.
    _delete_function(lam, fn, reads=150)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
