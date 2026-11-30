"""durable-handler-error-ends-history-with-execution-failed."""
from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-handler-error-ends-history-with-execution-failed"
GROUP = "durable-execution"
SERVICES = ["lambda"]

_HANDLER = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step


@durable_step
def reserve_seat(step_context, ticket):
    return {"reserved": ticket}


@durable_execution
def handler(event, context: DurableContext):
    held = context.step(reserve_seat(event["ticket"]))
    if event["outcome"] == "refuse":
        raise ValueError("ticket " + event["ticket"] + " cannot be confirmed")
    return held
'''

_TERMINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED"}
_EXECUTION_EVENTS = {"ExecutionStarted", "ExecutionSucceeded", "ExecutionFailed", "ExecutionTimedOut",
                     "ExecutionStopped"}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _budget(ctx, want_s: float) -> float:
    """A wait no longer than ``want_s`` and never past the run's remaining time."""
    return max(5.0, min(want_s, _time_left(ctx) - 30.0))


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("seats.py", _HANDLER)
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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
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
                raise AssertionError(f"log group still present after {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


def _make_role(ctx, fn_name: str) -> str:
    """An execution role allowed only the durable checkpoint calls on this one function."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-dfail-role-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
        "Resource": f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}:*",
    }]}
    iam.put_role_policy(RoleName=role, PolicyName="checkpoint", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="checkpoint"),
                             "NoSuchEntity"))
    return arn


def _settle_executions(lam, arns: list) -> None:
    """Stop any execution still running and wait until each one is terminal."""
    for arn in arns:
        deadline = time.monotonic() + 60.0
        while True:
            status = lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
            if status in _TERMINAL:
                break
            if status == "RUNNING":
                lam.stop_durable_execution(DurableExecutionArn=arn)
            if time.monotonic() > deadline:
                raise AssertionError(f"execution still {status!r} after 60s of cleanup")
            time.sleep(2)


def _create_function(ctx, lam, name: str, role_arn: str) -> None:
    deadline = time.monotonic() + _budget(ctx, 90.0)
    attempt = 0
    while True:
        attempt += 1
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="seats.handler",
                Code={"ZipFile": _package()}, Timeout=30, MemorySize=256,
                DurableConfig={"ExecutionTimeout": 120, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            # A just-created role is not yet assumable by Lambda; nothing else is retried.
            if (exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt >= 10
                    or time.monotonic() > deadline):
                raise
            time.sleep(min(2 ** attempt, 10))


def _wait_active(ctx, lam, name: str) -> None:
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        if cfg["State"] == "Active":
            return
        assert cfg["State"] != "Failed", f"function never became Active: {cfg.get('StateReasonCode')!r}"
        assert time.monotonic() < deadline, f"function still {cfg['State']!r} at the deadline"
        time.sleep(2)


def _arn_shape(ctx, fn: str, execution: str):
    """The durable execution ARN of ``execution`` on ``$LATEST`` of this account's function ``fn``."""
    return re.compile(rf"arn:[a-z-]+:lambda:{re.escape(ctx.region)}:{re.escape(ctx.account)}:function:"
                      rf"{re.escape(fn)}:\$LATEST/durable-execution/{re.escape(execution)}/[A-Za-z0-9_-]+")


def _start(ctx, lam, name: str, execution: str, event: dict) -> str:
    resp = lam.invoke(FunctionName=name, Qualifier="$LATEST", InvocationType="Event",
                      Payload=json.dumps(event).encode(), DurableExecutionName=execution)
    assert resp["StatusCode"] == 202, f"an Event invoke answered {resp['StatusCode']!r}, not 202"
    arn = resp.get("DurableExecutionArn")
    assert isinstance(arn, str) and _arn_shape(ctx, name, execution).fullmatch(arn), (
        f"the durable invoke's DurableExecutionArn does not name this function and execution: "
        f"{'absent' if arn is None else f'{len(arn)} chars'}"
    )
    return arn


def _finish(ctx, lam, arn: str) -> dict:
    deadline = time.monotonic() + _budget(ctx, 150.0)
    while True:
        try:
            got = lam.get_durable_execution(DurableExecutionArn=arn)
            if got["Status"] in _TERMINAL:
                return got
            state = got["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            state = "not yet visible"
        assert time.monotonic() < deadline, f"execution still {state!r} at the deadline"
        time.sleep(2)


def _history(lam, arn: str, *, newest_first: bool = False) -> list:
    events: list = []
    kwargs = {"DurableExecutionArn": arn, "MaxItems": 100, "IncludeExecutionData": True,
              "ReverseOrder": newest_first}
    while True:
        page = lam.get_durable_execution_history(**kwargs)
        events.extend(page["Events"])
        if not page.get("NextMarker"):
            return events
        kwargs["Marker"] = page["NextMarker"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An error a durable handler raises ends its execution FAILED, and the history closes on one
    ExecutionFailed event carrying that error after the checkpointed step, while a twin execution
    of the same function that does not raise ends on ExecutionSucceeded with no ExecutionFailed.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_GetDurableExecutionHistory.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-functions.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-dfail-fn-")
    role_arn = _make_role(ctx, fn)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_function(ctx, lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    _wait_active(ctx, lam, fn)

    started: list = []
    ctx.on_cleanup(lambda: _settle_executions(lam, started))
    refused_ticket = uuid.uuid4().hex[:12]
    kept_ticket = uuid.uuid4().hex[:12]
    failing = _start(ctx, lam, fn, ctx.unique_name("sim2real-dfail-x-"), {"ticket": refused_ticket,
                                                                      "outcome": "refuse"})
    started.append(failing)
    passing = _start(ctx, lam, fn, ctx.unique_name("sim2real-dfail-y-"), {"ticket": kept_ticket,
                                                                      "outcome": "confirm"})
    started.append(passing)

    # Twin control: the same function and step, with no raise, succeeds with the step's result.
    ok = _finish(ctx, lam, passing)
    assert ok["Status"] == "SUCCEEDED", f"the non-raising execution ended {ok['Status']!r}"
    assert json.loads(ok["Result"]) == {"reserved": kept_ticket}, f"its result was {ok.get('Result')!r}"
    ok_types = [e["EventType"] for e in _history(lam, passing) if e["EventType"] in _EXECUTION_EVENTS]
    assert ok_types == ["ExecutionStarted", "ExecutionSucceeded"], (
        f"the succeeding execution's own events were {ok_types!r}"
    )

    want_message = f"ticket {refused_ticket} cannot be confirmed"
    bad = _finish(ctx, lam, failing)
    assert bad["Status"] == "FAILED", f"the raising execution ended {bad['Status']!r}, not FAILED"
    assert "Result" not in bad, f"a FAILED execution still reported a result: {bad['Result']!r}"
    assert (bad["Error"]["ErrorType"], bad["Error"]["ErrorMessage"]) == ("ValueError", want_message), (
        f"GetDurableExecution reported the error as {bad['Error']!r}"
    )

    events = _history(lam, failing)
    kinds = [e["EventType"] for e in events]
    own = [k for k in kinds if k in _EXECUTION_EVENTS]
    assert own == ["ExecutionStarted", "ExecutionFailed"], (
        f"the failing execution's own events in chronological order were {own!r}"
    )
    failed = [e for e in events if e["EventType"] == "ExecutionFailed"][0]
    payload = failed["ExecutionFailedDetails"]["Error"]["Payload"]
    assert (payload["ErrorType"], payload["ErrorMessage"]) == ("ValueError", want_message), (
        f"the ExecutionFailed event carried {payload!r}"
    )
    steps = [i for i, e in enumerate(events)
             if e["EventType"] == "StepSucceeded" and e.get("Name") == "reserve_seat"]
    assert len(steps) == 1, f"expected one StepSucceeded for the step before the raise, got {kinds!r}"
    assert steps[0] < kinds.index("ExecutionFailed"), f"the step did not precede the failure: {kinds!r}"
    # The payload is the SDK's own serialization of the step result: grade that it is stored whole.
    stored = events[steps[0]]["StepSucceededDetails"]["Result"]
    assert stored["Truncated"] is False and refused_ticket in stored["Payload"], (
        f"the checkpointed step result was {stored!r}"
    )

    newest = _history(lam, failing, newest_first=True)
    assert [e["EventId"] for e in newest] == [e["EventId"] for e in reversed(events)], (
        f"ReverseOrder returned {[e['EventType'] for e in newest]!r}, not the chronological history reversed"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
