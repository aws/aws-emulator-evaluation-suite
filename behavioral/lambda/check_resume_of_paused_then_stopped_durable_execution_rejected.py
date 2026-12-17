"""resume-of-paused-then-stopped-durable-execution-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resume-of-paused-then-stopped-durable-execution-rejected"
GROUP = "durable-pause-resume"
SERVICES = ["lambda"]

_COOL_DOWN = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration


@durable_execution
def handler(event, context: DurableContext):
    context.wait(Duration.from_seconds(600), name="cool-down")
    return {"batch": event["batch"], "released": True}
'''

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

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
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _refusal(call) -> tuple:
    """The (code, message) ``call`` is refused with; an unexpected success raises."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call answered {result!r}")


def _status_becomes(lam, arn: str, want: str, budget_s: float = 120.0) -> str:
    """Poll GetDurableExecution until its Status is ``want``; raise with the last status."""
    deadline = time.monotonic() + budget_s
    while True:
        status = lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
        if status == want:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"status {want!r} not reached in {budget_s}s; last {status!r}")
        time.sleep(2)


def _history_kinds(lam, arn: str, max_pages: int = 20) -> list:
    """Every EventType in the execution's history, following NextMarker to the last page."""
    kinds, marker = [], None
    for _ in range(max_pages):
        page = lam.get_durable_execution_history(
            DurableExecutionArn=arn, IncludeExecutionData=False, MaxItems=100,
            **({"Marker": marker} if marker else {}))
        kinds += [e["EventType"] for e in page["Events"]]
        marker = page.get("NextMarker")
        if not marker:
            return kinds
    raise AssertionError(f"history still paging after {max_pages} pages; {len(kinds)} events read")


def _history_records(lam, arn: str, kind: str, budget_s: float = 120.0) -> list:
    """Poll the full history until it holds a ``kind`` event; raise with the kinds last read."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            kinds = _history_kinds(lam, arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            kinds = []
        if kind in kinds:
            return kinds
        if time.monotonic() > deadline:
            raise AssertionError(f"no {kind} event in {budget_s}s; history kinds {kinds!r}")
        time.sleep(2)


def _stop_unless_stopped(lam, arn: str) -> None:
    if lam.get_durable_execution(DurableExecutionArn=arn)["Status"] in ("RUNNING", "PAUSED",
                                                                        "PAUSING"):
        lam.stop_durable_execution(DurableExecutionArn=arn)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A paused durable execution that is then stopped stays STOPPED and refuses
    ResumeDurableExecution, while a twin paused at the same point resumes to RUNNING; only
    the twin's full history records ExecutionResumed.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-pause-resume.html
    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_StopDurableExecution.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-psr-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_TRUST,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="cool-down-run", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
            "lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState",
            "logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]}],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="cool-down-run"), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-psr-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("cooldown.py", _COOL_DOWN)
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="cooldown.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=30, MemorySize=256,
                DurableConfig={"ExecutionTimeout": 1200, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A new role is assumable by Lambda only after IAM propagates it; no read reports that.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    arns = {}
    for role_of in ("stopped", "twin"):
        started = lam.invoke(FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
                             Payload=json.dumps({"batch": role_of}).encode(),
                             DurableExecutionName=ctx.unique_name(f"{role_of}-"))
        assert started["StatusCode"] == 202, f"Invoke Event answered {started['StatusCode']!r}"
        arn = started["DurableExecutionArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: _stop_unless_stopped(lam, a),
                                 "ResourceNotFoundException"))
        arns[role_of] = arn
    for arn in arns.values():
        _history_records(lam, arn, "WaitStarted")
        lam.pause_durable_execution(DurableExecutionArn=arn, Reason="freeze the batch")
        _status_becomes(lam, arn, "PAUSED")

    target = arns["stopped"]
    lam.stop_durable_execution(DurableExecutionArn=target)
    stopped = _status_becomes(lam, target, "STOPPED")
    assert stopped == "STOPPED", f"the stopped execution reads {stopped!r}"

    got = _refusal(lambda: lam.resume_durable_execution(DurableExecutionArn=target,
                                                        Reason="thaw the batch"))
    assert got == ("ResourceConflictException",
                   "Durable Execution is in a terminal state and cannot be resumed."), (
        f"ResumeDurableExecution of the stopped execution answered {got!r}"
    )
    after = lam.get_durable_execution(DurableExecutionArn=target)
    assert after["Status"] == "STOPPED", f"the refused resume moved it to {after['Status']!r}"

    lam.resume_durable_execution(DurableExecutionArn=arns["twin"], Reason="thaw the batch")
    twin = _status_becomes(lam, arns["twin"], "RUNNING")
    assert twin == "RUNNING", f"the twin read {twin!r} after its resume"
    twin_kinds = _history_records(lam, arns["twin"], "ExecutionResumed")
    assert "ExecutionPaused" in twin_kinds, f"the twin's history lacks its pause: {twin_kinds!r}"

    kinds = _history_kinds(lam, target)
    assert "ExecutionPaused" in kinds, f"the stopped execution's history lacks its pause: {kinds!r}"
    assert "ExecutionResumed" not in kinds, f"the refused resume was recorded: {kinds!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
