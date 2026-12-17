"""durable-paused-execution-holds-a-completed-callback-until-resumed."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-paused-execution-holds-a-completed-callback-until-resumed"
GROUP = "durable-pause"
SERVICES = ["lambda"]

_SOURCE = '''
import json

from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration, WaitForCallbackConfig


def _hand_off(callback_id, callback_context):
    return None


def _as_obj(value):
    if isinstance(value, (bytes, bytearray)):
        value = value.decode("utf-8")
    if isinstance(value, str):
        value = json.loads(value)
    return value


@durable_execution
def handler(event, context: DurableContext):
    answer = context.wait_for_callback(
        _hand_off,
        name="approval",
        config=WaitForCallbackConfig(timeout=Duration.from_seconds(600)),
    )
    return {"approved": _as_obj(answer).get("ticket")}
'''

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_BASIC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_OPEN = ("RUNNING", "PAUSING", "PAUSED")


def _teardown(undo, *not_found: str):
    """Cleanup that runs ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 2, interval_s: float = 2.0,
                    budget_s: float = 10.0) -> None:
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


def _until(probe, what: str, budget_s: float = 180.0, every_s: float = 2.0):
    """First truthy ``probe()`` result; raises naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {budget_s}s waiting for {what}")
        time.sleep(every_s)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _make_role(ctx, iam, fn: str) -> str:
    """An execution role with log writes plus checkpoint and state reads on ``fn`` only."""
    name = ctx.unique_name("sim2real-pause-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_BASIC), "NoSuchEntity"))
    scope = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}:*"
    iam.put_role_policy(
        RoleName=name, PolicyName="durable-checkpoints",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
            "Resource": scope,
        }]}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="durable-checkpoints"),
        "NoSuchEntity"))
    return arn


def _delete_function(lam, fn: str, wait_s: float = 40.0) -> None:
    """DeleteFunction, then wait until reads find it gone before its role is removed."""
    lam.delete_function(FunctionName=fn)
    deadline = time.monotonic() + wait_s
    while True:
        try:
            lam.get_function(FunctionName=fn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"function still readable {wait_s}s after its delete")
        time.sleep(2)


def _create_function(ctx, lam, fn: str, role_arn: str) -> None:
    """CreateFunction, retrying only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _package()}, Timeout=30,
                DurableConfig={"ExecutionTimeout": 900, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or \
                    "cannot be assumed" not in msg or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: _delete_function(lam, fn), "ResourceNotFoundException"))
    _until(lambda: lam.get_function_configuration(FunctionName=fn)["State"] == "Active",
           "the function to become Active", 120)


def _history_if_visible(lam, arn: str) -> list:
    """The history, or no events while a just-started execution is not yet readable."""
    try:
        return _history(lam, arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise


def _history(lam, arn: str) -> list:
    events, marker = [], None
    while True:
        kw = {"DurableExecutionArn": arn, "MaxItems": 1000}
        if marker:
            kw["Marker"] = marker
        page = lam.get_durable_execution_history(**kw)
        events.extend(page.get("Events", []))
        marker = page.get("NextMarker")
        if not marker:
            return events


def _types(events: list) -> list:
    return [e.get("EventType") for e in events]


def _stop_if_open(lam, arn: str) -> None:
    """Stop the execution unless it already closed, so no paused execution outlives the check."""
    status = lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
    if status in _OPEN:
        lam.stop_durable_execution(DurableExecutionArn=arn)


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "depends:aws-managed-policy:AWSLambdaBasicExecutionRole",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A callback completed while its durable execution is PAUSED is recorded but runs no code:
    the execution stays PAUSED until ResumeDurableExecution, then finishes with the callback result.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-pause-resume.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-pause-fn-")
    ticket = ctx.unique_name("ticket-")
    pause_reason = "downstream maintenance window"

    # Registered first so it runs last, after the function and role are gone.
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    role_arn = _make_role(ctx, iam, fn)
    _create_function(ctx, lam, fn, role_arn)

    started = lam.invoke(
        FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
        DurableExecutionName=ctx.unique_name("run-"), Payload=b"{}",
    )
    assert started["StatusCode"] == 202, f"async durable invoke gave {started['StatusCode']!r}"
    arn = started["DurableExecutionArn"]
    ctx.on_cleanup(_teardown(lambda: _stop_if_open(lam, arn), "ResourceNotFoundException"))

    def callback_id():
        for ev in _history_if_visible(lam, arn):
            details = ev.get("CallbackStartedDetails")
            if details:
                return details["CallbackId"]
        return None

    cb = _until(callback_id, "the execution to start waiting on its callback")

    lam.pause_durable_execution(DurableExecutionArn=arn, Reason=pause_reason)
    paused = _until(
        lambda: (lambda d: d if d["Status"] == "PAUSED" else None)(
            lam.get_durable_execution(DurableExecutionArn=arn)),
        "the execution to reach PAUSED")
    details = paused.get("PauseDetails") or {}
    assert details.get("Reason") == pause_reason, f"PauseDetails were {details!r}"
    assert details.get("ExecutionTimeoutPaused") is True, (
        f"ExecutionTimeoutPaused defaults to true, PauseDetails were {details!r}")

    lam.send_durable_execution_callback_success(
        CallbackId=cb, Result=json.dumps({"ticket": ticket}).encode())
    held = _until(lambda: (lambda evs: evs if "CallbackSucceeded" in _types(evs) else None)(
        _history(lam, arn)), "the callback completion to enter the history")
    assert "ExecutionSucceeded" not in _types(held), (
        f"the paused execution ran to completion before resume: {_types(held)!r}")
    status = lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
    assert status == "PAUSED", f"a completed callback moved the paused execution to {status!r}"

    lam.resume_durable_execution(DurableExecutionArn=arn, Reason="maintenance finished")
    done = _until(
        lambda: (lambda d: d if d["Status"] not in _OPEN else None)(
            lam.get_durable_execution(DurableExecutionArn=arn)),
        "the resumed execution to close")
    assert done["Status"] == "SUCCEEDED", f"resumed execution ended {done['Status']!r}"
    assert json.loads(done["Result"]) == {"approved": ticket}, (
        f"the resumed run did not return the callback's ticket: {done.get('Result')!r}")

    events = _history(lam, arn)
    order: dict = {}
    for ev in events:
        order.setdefault(ev.get("EventType"), ev["EventId"])
    for needed in ("ExecutionPaused", "CallbackSucceeded", "ExecutionResumed", "ExecutionSucceeded"):
        assert needed in order, f"history lacks {needed}: {_types(events)!r}"
    assert order["ExecutionPaused"] < order["CallbackSucceeded"] < order["ExecutionResumed"] \
        < order["ExecutionSucceeded"], f"history event ids by type were {order!r}"
    # Each handler invocation closes with InvocationCompleted: none may fall between the
    # completed callback and the resume, and the resume must bring one.
    runs = [ev["EventId"] for ev in events if ev.get("EventType") == "InvocationCompleted"]
    held_runs = [i for i in runs if order["CallbackSucceeded"] < i < order["ExecutionResumed"]]
    assert held_runs == [], (
        f"the handler ran while paused (InvocationCompleted ids {held_runs!r}): {_types(events)!r}")
    resumed_runs = [i for i in runs if i > order["ExecutionResumed"]]
    assert len(resumed_runs) >= 1, (
        f"no handler invocation completed after the resume: {_types(events)!r}")

    # A durable function's delete settles slowly; finish it here rather than in teardown.
    _delete_function(lam, fn, 240.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
