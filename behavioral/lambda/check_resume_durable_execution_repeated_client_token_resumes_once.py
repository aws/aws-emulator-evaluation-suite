"""resume-durable-execution-repeated-client-token-resumes-once."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resume-durable-execution-repeated-client-token-resumes-once"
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
    name = ctx.unique_name("sim2real-drs-role-")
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A ResumeDurableExecution repeated with the same ClientToken succeeds without resuming again:
    one ExecutionResumed per token, and the resumed execution still completes its pending callback.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-pause-resume.html
    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_ResumeDurableExecution.html
    """
    lam = ctx.client("lambda")
    fn_name = ctx.unique_name("sim2real-drs-fn-")
    _durable_function(ctx, lam, fn_name, _execution_role(ctx, fn_name))

    started = lam.invoke(FunctionName=fn_name, Qualifier="$LATEST", InvocationType="Event",
                         DurableExecutionName=ctx.unique_name("order-"),
                         Payload=json.dumps({"order": "A-17"}).encode())
    assert started["StatusCode"] == 202, f"asynchronous invoke answered {started['StatusCode']!r}"
    arn = started["DurableExecutionArn"]
    ctx.on_cleanup(_undo(lambda: _stop_if_open(lam, arn), "ResourceNotFoundException"))

    events = _wait_for(ctx, lambda: _events_or_none(lam, arn),
                       lambda ev: "CallbackStarted" in _kinds(ev), 120, "the callback wait")
    callback_id = next(e["CallbackStartedDetails"]["CallbackId"] for e in events
                       if e["EventType"] == "CallbackStarted")

    lam.pause_durable_execution(DurableExecutionArn=arn, ClientToken=ctx.unique_name("p1-"),
                                Reason="hold for review")
    _wait_for(ctx, lambda: _status(lam, arn), lambda s: s == "PAUSED", 60, "status PAUSED")

    token = ctx.unique_name("r1-")
    first = lam.resume_durable_execution(DurableExecutionArn=arn, ClientToken=token,
                                         Reason="review done")
    assert first["ResponseMetadata"]["HTTPStatusCode"] == 202, (
        f"resume answered HTTP {first['ResponseMetadata']['HTTPStatusCode']!r}, expected 202")
    _wait_for(ctx, lambda: _status(lam, arn), lambda s: s == "RUNNING", 60, "status RUNNING")
    again = lam.resume_durable_execution(DurableExecutionArn=arn, ClientToken=token,
                                         Reason="review done")
    assert again["ResponseMetadata"]["HTTPStatusCode"] == 202, (
        f"the repeated resume answered HTTP {again['ResponseMetadata']['HTTPStatusCode']!r}")
    fresh = _refusal(lambda: lam.resume_durable_execution(
        DurableExecutionArn=arn, ClientToken=ctx.unique_name("r9-"), Reason="review done"))
    assert fresh == (
        "ResourceConflictException", "Durable Execution is not paused and cannot be resumed."), (
        f"a fresh token on the running execution gave {fresh!r}")

    # A second pause and resume under fresh tokens is the control: its events land after any
    # event the repeated request could have produced.
    lam.pause_durable_execution(DurableExecutionArn=arn, ClientToken=ctx.unique_name("p2-"),
                                Reason="hold again")
    _wait_for(ctx, lambda: _status(lam, arn), lambda s: s == "PAUSED", 60, "second PAUSED")
    lam.resume_durable_execution(DurableExecutionArn=arn, ClientToken=ctx.unique_name("r2-"),
                                 Reason="second release")
    events = _wait_for(ctx, lambda: _events(lam, arn),
                       lambda ev: _kinds(ev).count("ExecutionResumed") >= 2, 60,
                       "the second ExecutionResumed event")
    flow = [k for k in _kinds(events) if k in ("ExecutionPaused", "ExecutionResumed")]
    assert flow == ["ExecutionPaused", "ExecutionResumed", "ExecutionPaused", "ExecutionResumed"], (
        f"pause/resume events in history were {flow!r}; the repeated token must add none")
    reasons = [e["ExecutionResumedDetails"]["Reason"]["Payload"] for e in events
               if e["EventType"] == "ExecutionResumed"]
    assert reasons == ["review done", "second release"], f"resume reasons recorded: {reasons!r}"

    _wait_for(ctx, lambda: _status(lam, arn), lambda s: s == "RUNNING", 60, "RUNNING again")
    lam.send_durable_execution_callback_success(CallbackId=callback_id,
                                                Result=json.dumps({"ok": True}).encode())
    done = _wait_for(ctx, lambda: lam.get_durable_execution(DurableExecutionArn=arn),
                     lambda d: d["Status"] in _TERMINAL, 120, "a terminal status")
    assert done["Status"] == "SUCCEEDED", f"the resumed execution ended {done['Status']!r}"
    assert json.loads(done["Result"]) == {"order": "A-17", "reply": {"ok": True}}, (
        f"the resumed execution returned {done.get('Result')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
