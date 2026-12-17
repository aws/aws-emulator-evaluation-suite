"""stop-of-paused-durable-execution-ends-it-and-resume-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-of-paused-durable-execution-ends-it-and-resume-rejected"
GROUP = "durable-stop"
SERVICES = ["lambda"]

_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step
from aws_durable_execution_sdk_python.config import Duration


@durable_step
def draft(step_context, doc):
    return "drafted " + doc


@durable_step
def publish(step_context, doc):
    return "published " + doc


@durable_execution
def handler(event, context: DurableContext):
    first = context.step(draft(event["doc"]))
    context.wait(Duration.from_seconds(600), name="review-window")
    return {"first": first, "last": context.step(publish(event["doc"]))}
'''

_FINISHED = {"SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED"}
_ROLE_NOT_READY = "The role defined for the function cannot be assumed by Lambda."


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


def _poll(ctx, read, done, cap_s: float, what: str):
    """Read until ``done(value)`` holds, within ``cap_s`` and the time the runner has left."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {what}; last read {value!r}")
        time.sleep(2)


def _refused(call):
    """The (code, message) of a refused call; raise if the call succeeds."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _role(ctx, fn: str) -> str:
    """An execution role allowed to checkpoint this function and write its logs."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-stoppause-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
         "Resource": [fn_arn, f"{fn_arn}:*"]},
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn}:*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="durable-run", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="durable-run"), "NoSuchEntity"))
    return arn


def _drop_function(lam, fn: str) -> None:
    """Delete the function, then wait until it reads as gone so its role outlives it."""
    lam.delete_function(FunctionName=fn)
    deadline = time.monotonic() + 150
    while True:
        try:
            lam.get_function(FunctionName=fn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"function {fn!r} still readable 150 s after its delete")
        time.sleep(2)


def _function(ctx, lam, fn: str, role_arn: str) -> None:
    bundle = io.BytesIO()
    with zipfile.ZipFile(bundle, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("docs_flow.py", _SOURCE)
    ctx.on_cleanup(lambda: _reap_log_group(ctx.client("logs"), f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="docs_flow.handler",
                Code={"ZipFile": bundle.getvalue()}, Timeout=30, MemorySize=256,
                DurableConfig={"ExecutionTimeout": 900, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # Lambda cannot assume a fresh role until IAM has propagated it.
            if exc.response["Error"]["Message"] != _ROLE_NOT_READY or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: _drop_function(lam, fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _history(lam, arn: str) -> list:
    """Every history event of the execution, all pages."""
    events, marker = [], None
    while True:
        args = {"DurableExecutionArn": arn, "IncludeExecutionData": True, "MaxItems": 1000}
        if marker:
            args["Marker"] = marker
        page = lam.get_durable_execution_history(**args)
        events.extend(page["Events"])
        marker = page.get("NextMarker")
        if not marker:
            return events


def _close(lam, arn: str) -> None:
    """Stop the execution unless it already finished."""
    try:
        status = lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if status not in _FINISHED:
        lam.stop_durable_execution(DurableExecutionArn=arn)


def _parked(lam, arn: str) -> bool:
    """True once the wait has begun and the invocation that began it has returned."""
    try:
        events = _history(lam, arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return False
        raise
    started = [e["EventId"] for e in events if e["EventType"] == "WaitStarted"]
    returned = [e["EventId"] for e in events if e["EventType"] == "InvocationCompleted"]
    return bool(started) and any(r > started[0] for r in returned)


def _start_parked(ctx, lam, fn: str, doc: str) -> str:
    """Start one execution, register its stop, and return its ARN once it waits."""
    started = lam.invoke(FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
                         DurableExecutionName=ctx.unique_name("doc-"),
                         Payload=json.dumps({"doc": doc}).encode())
    assert started["StatusCode"] == 202, f"the durable start answered {started['StatusCode']!r}"
    arn = started["DurableExecutionArn"]
    ctx.on_cleanup(lambda a=arn: _close(lam, a))
    _poll(ctx, lambda: _parked(lam, arn), bool, 120, f"execution for {doc} to park in its wait")
    return arn


def _status(lam, arn: str) -> str:
    return lam.get_durable_execution(DurableExecutionArn=arn)["Status"]


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """StopDurableExecution ends a PAUSED execution as STOPPED with the stop closing its history,
    and a later resume of it is refused, while a paused twin that is not stopped resumes.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-pause-resume.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-managing-executions.html
    """
    lam = ctx.client("lambda")
    fn = ctx.unique_name("sim2real-stoppause-")
    _function(ctx, lam, fn, _role(ctx, fn))
    target = _start_parked(ctx, lam, fn, "D-1")
    twin = _start_parked(ctx, lam, fn, "D-2")

    for arn in (target, twin):
        lam.pause_durable_execution(DurableExecutionArn=arn, Reason="legal hold")
    for arn in (target, twin):
        _poll(ctx, lambda a=arn: _status(lam, a), lambda s: s == "PAUSED", 120, "status PAUSED")

    lam.stop_durable_execution(DurableExecutionArn=target)
    final = _poll(ctx, lambda: lam.get_durable_execution(DurableExecutionArn=target),
                  lambda d: d["Status"] in _FINISHED, 120, "the paused run to end")
    assert final["Status"] == "STOPPED", f"a paused run that was stopped ended {final['Status']!r}"

    got = _refused(lambda: lam.resume_durable_execution(DurableExecutionArn=target,
                                                        Reason="hold lifted"))
    assert got == ("ResourceConflictException",
                   "Durable Execution is in a terminal state and cannot be resumed."), (
        f"resuming a stopped execution answered {got!r}"
    )
    assert _status(lam, target) == "STOPPED", "the refused resume changed the stopped status"

    lam.resume_durable_execution(DurableExecutionArn=twin, Reason="hold lifted")
    _poll(ctx, lambda: _status(lam, twin), lambda s: s == "RUNNING", 120, "the twin to resume")

    events = _poll(ctx, lambda: _history(lam, target),
                   lambda evs: any(e["EventType"] == "ExecutionStopped" for e in evs), 60,
                   "the ExecutionStopped event")
    kinds = [e["EventType"] for e in events]
    assert kinds.count("ExecutionPaused") == 1 and kinds.count("ExecutionStopped") == 1, (
        f"expected one pause and one stop in history, got {kinds!r}"
    )
    assert "ExecutionResumed" not in kinds, f"the refused resume reached history: {kinds!r}"
    assert kinds[-1] == "ExecutionStopped", f"ExecutionStopped must close the history: {kinds!r}"
    assert kinds.index("ExecutionPaused") < kinds.index("ExecutionStopped"), (
        f"the stop must follow the pause in history: {kinds!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
