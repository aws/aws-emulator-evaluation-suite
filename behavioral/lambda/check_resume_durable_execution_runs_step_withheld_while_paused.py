"""resume-durable-execution-runs-step-withheld-while-paused."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resume-durable-execution-runs-step-withheld-while-paused"
GROUP = "state-machine"
SERVICES = ["lambda"]

_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration


@durable_execution
def handler(event, context: DurableContext):
    context.wait(Duration.from_seconds(8), name="hold")
    return {"finished": context.step(lambda _: event["marker"] + "-done", name="finish")}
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


def _make_role(ctx, fn_name: str) -> str:
    """An execution role that writes logs and may checkpoint its own function's executions."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-behav-dxresume-")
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
    fn_name = ctx.unique_name("sim2real-behav-dxresume-")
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
                DurableConfig={"ExecutionTimeout": 300, "RetentionPeriodInDays": 1},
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


# timing:real-time — workflow: 8 s https://docs.aws.amazon.com/lambda/latest/dg/durable-pause-resume.html
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole", "dp:api", "plane:data",
      "timing:real-time")
def run(ctx) -> None:
    """A wait that elapses while its execution is paused records its completion but runs no code;
    resuming invokes the function, which runs the withheld step and succeeds with its result.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-pause-resume.html
    """
    lam = ctx.client("lambda")
    fn_name = _make_function(ctx)
    marker = ctx.unique_name("m-")
    arn = _start(ctx, fn_name, ctx.unique_name("sim2real-run-"), {"marker": marker})
    ctx.on_cleanup(lambda a=arn: _settle(ctx, a))

    _wait_event(ctx, arn, "WaitStarted")
    lam.pause_durable_execution(
        DurableExecutionArn=arn, Reason="hold for review", ClientToken=str(uuid.uuid4()))
    _wait_status(ctx, arn, {"PAUSED"})

    # The wait's own completion is recorded while paused. The proof that the step after it is
    # withheld is the history order asserted at the end: its StepStarted follows ExecutionResumed.
    _wait_event(ctx, arn, "WaitSucceeded")
    held = lam.get_durable_execution(DurableExecutionArn=arn)
    assert held["Status"] == "PAUSED", f"a paused execution must stay PAUSED, got {held['Status']!r}"
    assert "Result" not in held, f"a paused execution has no result yet: {held.get('Result')!r}"

    resumed = lam.resume_durable_execution(
        DurableExecutionArn=arn, Reason="review passed", ClientToken=str(uuid.uuid4()))
    assert resumed["ResponseMetadata"]["HTTPStatusCode"] == 202, (
        f"ResumeDurableExecution answered {resumed['ResponseMetadata']['HTTPStatusCode']!r}, not 202")

    done = _wait_status(ctx, arn, {"SUCCEEDED"})
    assert json.loads(done["Result"]) == {"finished": f"{marker}-done"}, (
        f"the resumed execution should return the withheld step's output, got {done.get('Result')!r}")
    assert "PauseDetails" not in done, f"a resumed execution carries no PauseDetails: {done!r}"

    events = _history(lam, arn)
    kinds = [e["EventType"] for e in events]
    assert kinds.count("ExecutionPaused") == 1 and kinds.count("ExecutionResumed") == 1, (
        f"history should hold one ExecutionPaused and one ExecutionResumed, got {kinds!r}")
    paused_ev = events[kinds.index("ExecutionPaused")]
    resumed_ev = events[kinds.index("ExecutionResumed")]
    step_ev = next(e for e in events if e["EventType"] == "StepStarted" and e.get("Name") == "finish")
    detail = resumed_ev.get("ExecutionResumedDetails", {})
    assert detail.get("Reason", {}).get("Payload") == "review passed", (
        f"the ExecutionResumed event should carry the resume reason: {detail!r}")
    assert detail["ResumeRequestTimestamp"] >= paused_ev["ExecutionPausedDetails"]["PauseRequestTimestamp"], (
        "the resume request cannot precede the pause request")
    assert kinds.index("ExecutionPaused") < kinds.index("WaitSucceeded") < kinds.index("ExecutionResumed"), (
        f"the wait should complete between the pause and the resume, got {kinds!r}")
    assert step_ev["EventId"] > resumed_ev["EventId"], (
        f"the withheld step should start only after the resume, got {kinds!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
