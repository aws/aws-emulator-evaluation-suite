"""resume-durable-execution-not-paused-rejected."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resume-durable-execution-not-paused-rejected"
GROUP = "state-machine"
SERVICES = ["lambda"]

_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration


@durable_execution
def handler(event, context: DurableContext):
    context.wait(Duration.from_seconds(300), name="hold")
    return {"finished": True}
'''

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_LOGS_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_FINISHED = ("SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED")


def _budget(ctx, floor_s: float = 30.0, cap_s: float = 240.0) -> float:
    """Seconds one wait may take: what the runner leaves, kept between a floor and a cap."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(floor_s, min(cap_s, left - 60.0))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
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


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _make_role(ctx, fn_name: str) -> str:
    """An execution role that writes logs and may checkpoint its own function's executions."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-behav-dxresnp-")
    arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role_name, PolicyArn=_LOGS_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=_LOGS_POLICY), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
            "Resource": f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}:*",
        }],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="checkpoint", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="checkpoint"), "NoSuchEntity"))
    return arn


def _make_function(ctx) -> str:
    """A durable Python function, Active, with its role and log group torn down after it."""
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn_name = ctx.unique_name("sim2real-behav-dxresnp-")
    role_arn = _make_role(ctx, fn_name)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    ctx.on_cleanup(lambda n=fn_name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    # fixed-wait: IAM exposes no signal that a new role's policies are effective.
    time.sleep(8)
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn_name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="app.handler",
                Code={"ZipFile": buf.getvalue()},
                Timeout=30,
                DurableConfig={"ExecutionTimeout": 600, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A just-created role is not yet assumable by Lambda; retry while IAM propagates.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return fn_name


def _start(ctx, fn_name: str, name: str, payload: dict) -> str:
    """Start a durable execution asynchronously under ``name`` and return its ARN."""
    lam = ctx.client("lambda")
    resp = lam.invoke(
        FunctionName=fn_name,
        Qualifier="$LATEST",
        InvocationType="Event",
        DurableExecutionName=name,
        Payload=json.dumps(payload).encode(),
    )
    assert resp["StatusCode"] == 202, f"async durable invoke answered {resp['StatusCode']!r}, not 202"
    arn = resp.get("DurableExecutionArn", "")
    want = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}:$LATEST/durable-execution/{name}/"
    assert arn.startswith(want) and len(arn) > len(want), (
        f"DurableExecutionArn should be {want}<execution-id>, got {arn!r}")
    return arn


def _settle(ctx, arn: str) -> None:
    """Stop the execution unless it already finished or was deleted, then wait until terminal."""
    lam = ctx.client("lambda")
    try:
        status = lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if status not in _FINISHED:
        try:
            lam.stop_durable_execution(DurableExecutionArn=arn)
        except ClientError as exc:
            # It may have finished between the read and the stop.
            if exc.response["Error"]["Code"] != "ResourceConflictException":
                raise
    _wait_status(ctx, arn, _FINISHED)


def _wait_status(ctx, arn: str, wanted) -> dict:
    """Poll GetDurableExecution until its Status is one of ``wanted``.

    A just-started execution may read as not found until it is visible, so that is waited through.
    """
    lam = ctx.client("lambda")
    deadline = time.monotonic() + _budget(ctx)
    status = "not yet visible"
    while True:
        try:
            got = lam.get_durable_execution(DurableExecutionArn=arn)
            status = got["Status"]
            if status in wanted:
                return got
            if status in _FINISHED:
                raise AssertionError(f"execution ended {status!r} while waiting for {sorted(wanted)}")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {status!r} when the wait for {sorted(wanted)} ran out")
        time.sleep(2)


def _history(lam, arn: str) -> list[dict]:
    """Every event GetDurableExecutionHistory returns for the execution, every page."""
    events, marker = [], None
    while True:
        kwargs = {"DurableExecutionArn": arn, "IncludeExecutionData": True}
        if marker:
            kwargs["Marker"] = marker
        page = lam.get_durable_execution_history(**kwargs)
        events += page["Events"]
        marker = page.get("NextMarker")
        if not marker:
            return events


def _wait_event(ctx, arn: str, event_type: str) -> dict:
    """Poll the execution's history until an event of ``event_type`` is recorded; return it."""
    lam = ctx.client("lambda")
    deadline = time.monotonic() + _budget(ctx)
    while True:
        try:
            found = [e for e in _history(lam, arn) if e["EventType"] == event_type]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            found = []
        if found:
            return found[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"no {event_type} event in the execution history before the wait ran out")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:negative-classes",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole", "dp:api", "plane:control",
      "plane:data")
def run(ctx) -> None:
    """ResumeDurableExecution refuses an execution that was never paused and records no resume;
    after the execution is paused, the identical resume is accepted and returns it to RUNNING.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-pause-resume.html
    """
    lam = ctx.client("lambda")
    fn_name = _make_function(ctx)
    arn = _start(ctx, fn_name, ctx.unique_name("sim2real-run-"), {})
    ctx.on_cleanup(lambda a=arn: _settle(ctx, a))
    _wait_event(ctx, arn, "WaitStarted")
    _wait_status(ctx, arn, {"RUNNING"})

    def resume():
        return lam.resume_durable_execution(
            DurableExecutionArn=arn, Reason="carry on", ClientToken=str(uuid.uuid4()))

    refused = _error(resume)
    assert refused == ("ResourceConflictException",
                       "Durable Execution is not paused and cannot be resumed."), (
        f"resuming an execution that is not paused: got {refused!r}")
    still = lam.get_durable_execution(DurableExecutionArn=arn)
    assert still["Status"] == "RUNNING", f"a refused resume must leave it RUNNING: {still['Status']!r}"
    kinds = [e["EventType"] for e in _history(lam, arn)]
    assert "ExecutionResumed" not in kinds, f"a refused resume must record no ExecutionResumed: {kinds!r}"

    lam.pause_durable_execution(DurableExecutionArn=arn, ClientToken=str(uuid.uuid4()))
    _wait_status(ctx, arn, {"PAUSED"})
    accepted = resume()
    assert accepted["ResponseMetadata"]["HTTPStatusCode"] == 202, (
        f"resuming the PAUSED execution answered {accepted['ResponseMetadata']['HTTPStatusCode']!r}")
    back = _wait_status(ctx, arn, {"RUNNING"})
    assert "PauseDetails" not in back, f"a resumed execution carries no PauseDetails: {back!r}"
    event = _wait_event(ctx, arn, "ExecutionResumed")
    assert event.get("ExecutionResumedDetails", {}).get("Reason", {}).get("Payload") == "carry on", (
        f"the accepted resume should be recorded with its reason: {event!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
