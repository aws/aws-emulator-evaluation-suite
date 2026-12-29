"""resume-durable-execution-arn-in-another-partition-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resume-durable-execution-arn-in-another-partition-rejected"
GROUP = "durable-pause-resume"
SERVICES = ["lambda"]

_HANDLER = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration


@durable_execution
def handler(event, context: DurableContext):
    context.wait(Duration.from_seconds(int(event["hold_s"])))
    return {"held": event["hold_s"]}
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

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


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("holder.py", _HANDLER)
    return buf.getvalue()


def _execution_role(ctx, fn: str) -> str:
    """A role Lambda can assume that writes this function's logs and checkpoints its executions."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-behav-rpart-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    partition = arn.split(":")[1]
    function_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    log_arn = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn}"
    document = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": [log_arn, f"{log_arn}:*"]},
        {"Effect": "Allow",
         "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
         "Resource": [function_arn, f"{function_arn}:*"]},
    ]}
    iam.put_role_policy(RoleName=role_name, PolicyName="hold-and-checkpoint",
                        PolicyDocument=json.dumps(document))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="hold-and-checkpoint"),
        "NoSuchEntity"))
    # fixed-wait: an inline role policy has no readiness signal, and checkpoints need it in force
    time.sleep(8)
    return arn


def _create_function(lam, **kwargs) -> None:
    """CreateFunction, retried with backoff while the new role is not yet assumable by Lambda."""
    delay = 2.0
    for attempt in range(10):
        try:
            lam.create_function(**kwargs)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidParameterValueException"
                    or "cannot be assumed" not in err.get("Message", "") or attempt == 9):
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)


def _delete_function(lam, fn: str, budget_s: float = 240.0) -> None:
    """Delete the function, then poll until it reads not found, so its role outlives it."""
    try:
        lam.delete_function(FunctionName=fn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            lam.get_function(FunctionName=fn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"function still readable {budget_s}s after its delete")
        time.sleep(2)


def _close_execution(lam, arn: str, budget_s: float = 120.0) -> None:
    """Stop the execution while it is open and wait for a terminal status."""
    deadline = time.monotonic() + budget_s
    stop_sent = False
    while True:
        try:
            status = lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status not in ("RUNNING", "PAUSING", "PAUSED"):
            return
        if not stop_sent:
            try:
                lam.stop_durable_execution(DurableExecutionArn=arn)
                stop_sent = True
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceConflictException":
                    raise
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {status!r} {budget_s}s into its stop")
        time.sleep(2)


def _status_after(lam, arn: str, leaving, budget_s: float = 120.0) -> str:
    """The execution status once it is no longer one of ``leaving``."""
    deadline = time.monotonic() + budget_s
    while True:
        status = lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
        if status not in leaving:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"status stayed {status!r} for {budget_s}s")
        time.sleep(2)


def _event_types(lam, arn: str) -> list:
    kinds, marker = [], None
    while True:
        page = lam.get_durable_execution_history(
            DurableExecutionArn=arn, **({"Marker": marker} if marker else {}))
        kinds.extend(e["EventType"] for e in page.get("Events", []))
        marker = page.get("NextMarker")
        if not marker:
            return kinds


def _until_waiting(lam, arn: str, budget_s: float = 90.0) -> None:
    """Poll the history until the handler's wait has been checkpointed."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            if "WaitStarted" in _event_types(lam, arn):
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the execution recorded no WaitStarted within {budget_s}s")
        time.sleep(2)


def _refused(call) -> tuple:
    """(code, HTTP status, message) of the error ``call`` raises; a success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"].get("Message", ""))
    raise AssertionError(f"the resume was expected to be refused but answered {answer!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ResumeDurableExecution refuses an execution ARN whose partition is not the endpoint's as an
    invalid parameter and leaves the paused execution PAUSED, while the same ARN in the endpoint's
    own partition resumes it.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-pause-resume.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-behav-rpart-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    role_arn = _execution_role(ctx, fn)

    _create_function(lam, FunctionName=fn, Runtime="python3.13", Handler="holder.handler",
                     Role=role_arn, Code={"ZipFile": _package()}, Timeout=30,
                     DurableConfig={"ExecutionTimeout": 900, "RetentionPeriodInDays": 1},
                     Tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _delete_function(lam, fn))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 90})

    started = lam.invoke(FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
                         DurableExecutionName=ctx.unique_name("rpart-"),
                         Payload=json.dumps({"hold_s": 240}).encode())
    arn = started["DurableExecutionArn"]
    ctx.on_cleanup(lambda: _close_execution(lam, arn))
    shape = (rf"^arn:aws[a-z-]*:lambda:{re.escape(ctx.region)}:{ctx.account}:function:"
             rf"{re.escape(fn)}:\$LATEST/durable-execution/[a-zA-Z0-9_-]+/[a-zA-Z0-9_-]+$")
    assert re.fullmatch(shape, arn), f"the started execution's ARN has an unexpected shape: {arn!r}"
    assert started["StatusCode"] == 202, f"the asynchronous start answered {started['StatusCode']!r}"
    _until_waiting(lam, arn)

    lam.pause_durable_execution(DurableExecutionArn=arn, Reason="hold for review")
    assert _status_after(lam, arn, ("RUNNING", "PAUSING")) == "PAUSED", (
        "the pause did not leave the execution PAUSED")

    own_partition = arn.split(":")[1]
    foreign = "aws-cn" if own_partition != "aws-cn" else "aws"
    elsewhere = arn.replace(f"arn:{own_partition}:", f"arn:{foreign}:", 1)
    assert elsewhere != arn and elsewhere.startswith(f"arn:{foreign}:lambda:"), (
        f"the rewritten ARN does not name partition {foreign!r}")

    got = _refused(lambda: lam.resume_durable_execution(DurableExecutionArn=elsewhere,
                                                        Reason="released"))
    want = ("InvalidParameterValueException", 400, "Invalid Durable Execution ARN")
    assert got == want, f"resume through a {foreign!r} ARN: expected {want!r}, got {got!r}"

    held = lam.get_durable_execution(DurableExecutionArn=arn)
    assert held["Status"] == "PAUSED", (
        f"the refused resume moved the execution to {held['Status']!r}")
    assert "ExecutionResumed" not in _event_types(lam, arn), (
        "the refused resume was recorded in the history")

    lam.resume_durable_execution(DurableExecutionArn=arn, Reason="released")
    assert _status_after(lam, arn, ("PAUSED", "PAUSING")) == "RUNNING", (
        "the resume through the endpoint's own partition did not return the execution to RUNNING")
    deadline = time.monotonic() + 60
    kinds = _event_types(lam, arn)
    while "ExecutionResumed" not in kinds and time.monotonic() < deadline:
        time.sleep(2)
        kinds = _event_types(lam, arn)
    assert kinds.count("ExecutionPaused") == 1 and kinds.count("ExecutionResumed") == 1, (
        f"pause and resume events after the accepted resume: {kinds!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
