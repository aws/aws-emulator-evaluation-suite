"""durable-pause-withholds-a-completed-callback-until-resume."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-pause-withholds-a-completed-callback-until-resume"
GROUP = "durable-execution"
SERVICES = ["lambda"]

_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration, WaitForCallbackConfig


def _hand_off(callback_id, callback_context):
    return None


@durable_execution
def handler(event, context: DurableContext):
    got = context.wait_for_callback(
        _hand_off, name="await-signal",
        config=WaitForCallbackConfig(timeout=Duration.from_seconds(600)),
    )
    if isinstance(got, bytes):
        got = got.decode("utf-8")
    return {"label": event["label"], "signal": got}
'''

_DONE = {"SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED"}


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


def _status(lam, arn: str) -> str:
    return lam.get_durable_execution(DurableExecutionArn=arn, IncludeExecutionData=False)["Status"]


def _poll_status(lam, arn: str, wanted: set, what: str, budget_s: float = 180.0) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        status = _status(lam, arn)
        if status in wanted:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: status still {status!r} after {budget_s}s, wanted {sorted(wanted)}")
        time.sleep(2)


def _stop_if_running(lam, arn: str) -> None:
    """Stop an execution the check left waiting, so the function's deletion strands nothing."""
    try:
        if _status(lam, arn) in _DONE:
            return
        lam.stop_durable_execution(DurableExecutionArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _history(lam, arn: str) -> list:
    """Every event the execution's history holds, in EventId order."""
    events: list = []
    kwargs = {"DurableExecutionArn": arn, "MaxItems": 1000}
    while True:
        page = lam.get_durable_execution_history(**kwargs)
        events.extend(page.get("Events", []))
        if not page.get("NextMarker"):
            return sorted(events, key=lambda ev: ev["EventId"])
        kwargs["Marker"] = page["NextMarker"]


def _poll_history(lam, arn: str, done, what: str, budget_s: float = 180.0) -> list:
    """Read the history until ``done(events)``; a history not yet readable counts as empty."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            events = _history(lam, arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            events = []
        if done(events):
            return events
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not recorded in {budget_s}s; history types {_types(events)!r}")
        time.sleep(2)


def _types(events: list) -> list:
    return [ev["EventType"] for ev in events]


def _first(events: list, kind: str) -> int:
    """EventId of the first event of type ``kind``, or 0 when the history has none."""
    return next((ev["EventId"] for ev in events if ev["EventType"] == kind), 0)


def _suspended(events: list) -> bool:
    """The execution reached its callback and the invocation that started it has returned."""
    started = _first(events, "CallbackStarted")
    return bool(started) and any(
        ev["EventType"] == "InvocationCompleted" and ev["EventId"] > started for ev in events)


def _callback_id(events: list) -> str:
    return next(ev["CallbackStartedDetails"]["CallbackId"] for ev in events
                if ev.get("CallbackStartedDetails"))


def _start(ctx, lam, fn: str, label: str) -> str:
    name = ctx.unique_name(f"sim2real-{label}-")
    resp = lam.invoke(FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
                      Payload=json.dumps({"label": label}).encode(), DurableExecutionName=name)
    assert resp["StatusCode"] == 202, f"the asynchronous start answered {resp['StatusCode']}, expected 202"
    arn = resp.get("DurableExecutionArn")
    deadline = time.monotonic() + 60
    while not arn:
        found = lam.list_durable_executions_by_function(FunctionName=fn, DurableExecutionName=name)
        arn = next((e["DurableExecutionArn"] for e in found.get("DurableExecutions", [])), None)
        if not arn and time.monotonic() > deadline:
            raise AssertionError(f"the execution started as {label!r} never listed")
        if not arn:
            time.sleep(2)
    ctx.on_cleanup(lambda a=arn: _stop_if_running(lam, a))
    return arn


def _result(lam, arn: str) -> dict:
    run = lam.get_durable_execution(DurableExecutionArn=arn, IncludeExecutionData=True)
    return json.loads(run["Result"])


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A paused durable execution whose callback completes records only that success until
    ResumeDurableExecution, while a running twin finishes; resumed, it returns the callback's result,
    and DeleteDurableExecution then removes it from reads and lists but leaves the twin.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_PauseDurableExecution.html
    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_ResumeDurableExecution.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    fn = ctx.unique_name("sim2real-dpause-")

    role = f"{fn}-role"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    checkpoint = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
        "Resource": f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}:*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="checkpoint", PolicyDocument=json.dumps(checkpoint))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="checkpoint"),
                             "NoSuchEntity"))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("app.py", _SOURCE)
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=30,
                DurableConfig={"ExecutionTimeout": 900, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    deadline = time.monotonic() + 120
    while (state := lam.get_function_configuration(FunctionName=fn)["State"]) != "Active":
        if state == "Failed" or time.monotonic() > deadline:
            raise AssertionError(f"function settled {state!r}, expected Active")
        time.sleep(2)

    control = _start(ctx, lam, fn, "control")
    held = _start(ctx, lam, fn, "held")
    control_cb = _callback_id(_poll_history(lam, control, _suspended, "the twin suspending on its callback"))
    held_cb = _callback_id(_poll_history(lam, held, _suspended, "the held execution suspending on its callback"))

    lam.pause_durable_execution(DurableExecutionArn=held, Reason="hold for the check")
    assert _poll_status(lam, held, {"PAUSED"} | _DONE, "pausing the waiting execution") == "PAUSED", (
        "an execution paused while it waits on a callback must read PAUSED"
    )

    # The held callback completes first; the running twin's completes after and re-invokes it to the end.
    lam.send_durable_execution_callback_success(CallbackId=held_cb, Result=b'"for-held"')
    lam.send_durable_execution_callback_success(CallbackId=control_cb, Result=b'"for-control"')
    final = _poll_status(lam, control, _DONE, "the running twin finishing")
    assert final == "SUCCEEDED", f"the running twin finished {final!r}, expected SUCCEEDED"
    assert _result(lam, control) == {"label": "control", "signal": '"for-control"'}, (
        f"the running twin returned {_result(lam, control)!r}"
    )

    events = _poll_history(lam, held, lambda evs: _first(evs, "CallbackSucceeded") > 0,
                           "the paused execution's callback success")
    status = _status(lam, held)
    after_pause = _types([ev for ev in events if ev["EventId"] > _first(events, "ExecutionPaused")])
    assert (status, after_pause) == ("PAUSED", ["CallbackSucceeded"]), (
        f"after its twin finished, the paused execution read {status!r} with {after_pause!r} after its pause; "
        "expected PAUSED with only the callback success"
    )

    lam.resume_durable_execution(DurableExecutionArn=held, Reason="release")
    final = _poll_status(lam, held, _DONE, "the resumed execution finishing")
    assert final == "SUCCEEDED", f"the resumed execution finished {final!r}, expected SUCCEEDED"
    assert _result(lam, held) == {"label": "held", "signal": '"for-held"'}, (
        f"the resumed execution must return the callback it received while paused, got {_result(lam, held)!r}"
    )
    events = _history(lam, held)
    order = [_first(events, k) for k in
             ("ExecutionPaused", "CallbackSucceeded", "ExecutionResumed", "ExecutionSucceeded")]
    between = [ev["EventType"] for ev in events if order[0] < ev["EventId"] < order[2]]
    assert all(order) and order == sorted(order) and between == ["CallbackSucceeded"], (
        f"the history must run paused, callback success, resumed, succeeded with nothing else while paused; "
        f"got types {_types(events)!r}"
    )

    lam.delete_durable_execution(DurableExecutionArn=held)
    deadline = time.monotonic() + 120
    while True:
        try:
            status = _status(lam, held)
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            assert got == ("ResourceNotFoundException", "Durable Execution does not exist"), (
                f"reading a deleted execution answered {got!r}"
            )
            break
        assert status in ("DELETING", "SUCCEEDED"), f"a deleted execution read {status!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted execution still reads {status!r} after 120 s")
        time.sleep(2)
    names = [e["DurableExecutionArn"] for page in
             lam.get_paginator("list_durable_executions_by_function").paginate(FunctionName=fn)
             for e in page.get("DurableExecutions", [])]
    assert held not in names and control in names, (
        f"after the delete the function must list only the twin, listed {len(names)} execution(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
