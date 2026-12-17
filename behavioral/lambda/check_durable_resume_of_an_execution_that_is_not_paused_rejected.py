"""durable-resume-of-an-execution-that-is-not-paused-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-resume-of-an-execution-that-is-not-paused-rejected"
GROUP = "durable-pause-resume"
SERVICES = ["lambda"]

_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration, WaitForCallbackConfig


def _submit(callback_id, step_context):
    return None


@durable_execution
def handler(event, context: DurableContext):
    answer = context.wait_for_callback(
        _submit, name="gate",
        config=WaitForCallbackConfig(timeout=Duration.from_seconds(600)))
    return {"answer": answer}
'''

_TERMINAL = ("SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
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
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads")
            time.sleep(interval_s)


def _wait_for(read, done, budget_s: float, what: str):
    """Poll ``read()`` until ``done(value)``; raise quoting the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("gate.py", source)
    return buf.getvalue()


def _make_function(ctx, lam, iam, logs) -> str:
    """A durable Python function behind a role of its own, Active."""
    role = ctx.unique_name("sim2real-behav-dres-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grants = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
                   "lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
        "Resource": "*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="durable-runtime",
                        PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="durable-runtime"),
        "NoSuchEntity"))
    fn = ctx.unique_name("sim2real-behav-dres-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="gate.handler",
                Code={"ZipFile": _package(_SOURCE)}, Timeout=30, MemorySize=256,
                DurableConfig={"ExecutionTimeout": 900, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "role" not in err["Message"]:
                raise
            # A new role becomes assumable by Lambda only after IAM propagates it.
            time.sleep(min(2 ** attempt, 15))
    else:
        raise AssertionError("Lambda never accepted the freshly created execution role")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 90})
    return fn


def _begin(ctx, lam, fn: str, prefix: str) -> str:
    """Start one named durable execution and register its stop."""
    arn = lam.invoke(FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
                     Payload=b"{}", DurableExecutionName=ctx.unique_name(prefix))[
        "DurableExecutionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.stop_durable_execution(DurableExecutionArn=arn),
                             "ResourceNotFoundException"))
    return arn


def _history(lam, arn: str) -> list:
    """Every event of the execution's history, across its pages."""
    events, marker = [], None
    for _ in range(20):
        page = lam.get_durable_execution_history(
            DurableExecutionArn=arn, IncludeExecutionData=True,
            **({"Marker": marker} if marker else {}))
        events += page["Events"]
        marker = page.get("NextMarker")
        if not marker:
            return events
    raise AssertionError("the execution history did not end within 20 pages")


def _callback_id(lam, arn: str) -> str:
    """The CallbackId of the wait the execution is blocked on, once its history shows it."""

    def read():
        try:
            events = _history(lam, arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return None
            raise
        ids = [e["CallbackStartedDetails"]["CallbackId"] for e in events
               if "CallbackId" in e.get("CallbackStartedDetails", {})]
        return ids[0] if ids else None

    return _wait_for(read, lambda v: v is not None, 240, "a started callback")


def _status(lam, arn: str) -> dict:
    return lam.get_durable_execution(DurableExecutionArn=arn, IncludeExecutionData=True)




def _refusal(call):
    """``(code, message)`` of the ClientError ``call()`` raises; an accepted call raises instead."""
    try:
        out = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the request was accepted, answering {out!r}")


NOT_PAUSED = ("ResourceConflictException",
              "Durable Execution is not paused and cannot be resumed.")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ResumeDurableExecution refuses an execution that was never paused and records no resume;
    once the execution is PAUSED the identical resume is accepted and the execution completes.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_ResumeDurableExecution.html
    """
    lam = ctx.client("lambda")
    fn = _make_function(ctx, lam, ctx.client("iam"), ctx.client("logs"))

    arn = _begin(ctx, lam, fn, "open-")
    callback = _callback_id(lam, arn)

    got = _refusal(lambda: lam.resume_durable_execution(DurableExecutionArn=arn))
    assert got == NOT_PAUSED, f"resuming an execution that is not paused answered {got!r}"
    kinds = [e["EventType"] for e in _history(lam, arn)]
    assert "ExecutionResumed" not in kinds, (
        f"the refused resume was recorded in the history: {kinds!r}")
    assert _status(lam, arn)["Status"] == "RUNNING", "the refused resume changed the status"

    lam.pause_durable_execution(DurableExecutionArn=arn)
    _wait_for(lambda: _status(lam, arn), lambda e: e["Status"] == "PAUSED", 120, "PAUSED status")
    lam.resume_durable_execution(DurableExecutionArn=arn)
    _wait_for(lambda: _status(lam, arn), lambda e: e["Status"] == "RUNNING", 120,
              "RUNNING status after the accepted resume")

    lam.send_durable_execution_callback_success(CallbackId=callback, Result=b'"resumed"')
    done = _wait_for(lambda: _status(lam, arn), lambda e: e["Status"] in _TERMINAL, 180,
                     "a terminal status")
    assert done["Status"] == "SUCCEEDED", (
        f"the resumed execution ended {done['Status']!r} with error {done.get('Error')!r}")
    assert json.loads(done["Result"]) == {"answer": '"resumed"'}, (
        f"the resumed execution returned {done['Result']!r}")
    kinds = [e["EventType"] for e in _history(lam, arn)]
    assert kinds.count("ExecutionResumed") == 1, (
        f"expected exactly one ExecutionResumed event, history is {kinds!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
