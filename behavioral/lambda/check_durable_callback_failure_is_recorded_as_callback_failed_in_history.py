"""durable-callback-failure-is-recorded-as-callback-failed-in-history."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-callback-failure-is-recorded-as-callback-failed-in-history"
GROUP = "durable-execution"
SERVICES = ["lambda"]

_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.exceptions import CallbackError


@durable_execution
def handler(event, context: DurableContext):
    pending = context.create_callback(name="review-gate")
    try:
        answer = pending.result()
    except CallbackError as exc:
        return {"resolved": "failure", "detail": str(exc)}
    if isinstance(answer, bytes):
        answer = answer.decode("utf-8")
    return {"resolved": "success", "answer": answer}
'''


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A callback the caller fails is recorded as one CallbackFailed event carrying the sent error,
    and the resumed function sees the failure; a sibling callback resolved with success is not.

    Reference: https://docs.aws.amazon.com/durable-execution/sdk-reference/operations/callback/
    """
    lam = ctx.client("lambda")
    fn = ctx.unique_name("sim2real-cbfail-")
    _make_function(ctx, lam, fn)

    failed_arn = _start(ctx, lam, fn, ctx.unique_name("sim2real-deny-"))
    passed_arn = _start(ctx, lam, fn, ctx.unique_name("sim2real-allow-"))
    failed_cb = _callback_id(ctx, lam, failed_arn)
    passed_cb = _callback_id(ctx, lam, passed_arn)

    reason = f"review {fn[-8:]} denied"
    lam.send_durable_execution_callback_failure(
        CallbackId=failed_cb, Error={"ErrorType": "ReviewDenied", "ErrorMessage": reason})
    lam.send_durable_execution_callback_success(
        CallbackId=passed_cb, Result=json.dumps({"grant": "yes"}).encode())

    failed = _finish(ctx, lam, failed_arn)
    passed = _finish(ctx, lam, passed_arn)
    assert failed["Status"] == "SUCCEEDED", (
        f"the execution that handles its failed callback ended {failed['Status']!r}: "
        f"{failed.get('Error')!r}")
    seen = json.loads(failed["Result"])
    assert seen.get("resolved") == "failure", f"function did not observe the failure: {seen!r}"
    assert passed["Status"] == "SUCCEEDED", f"control ended {passed['Status']!r}"
    got = json.loads(passed["Result"])
    assert got == {"resolved": "success", "answer": json.dumps({"grant": "yes"})}, (
        f"control result {got!r}")

    events = _history(lam, failed_arn)
    kinds = [e["EventType"] for e in events]
    started = [e for e in events if e["EventType"] == "CallbackStarted"]
    closed = [e for e in events if e["EventType"] == "CallbackFailed"]
    assert len(started) == 1 and len(closed) == 1, (
        f"expected one CallbackStarted and one CallbackFailed, event types were {kinds!r}")
    assert "CallbackSucceeded" not in kinds, f"failed callback also succeeded: {kinds!r}"
    assert closed[0]["Id"] == started[0]["Id"], (
        "CallbackFailed names another operation than the callback that started")
    assert closed[0]["EventId"] > started[0]["EventId"], (
        f"CallbackFailed event {closed[0]['EventId']} precedes its start {started[0]['EventId']}")
    payload = closed[0]["CallbackFailedDetails"]["Error"].get("Payload", {})
    assert (payload.get("ErrorType"), payload.get("ErrorMessage")) == ("ReviewDenied", reason), (
        f"CallbackFailed carries {payload.get('ErrorType')!r} {payload.get('ErrorMessage')!r}")

    ctrl = [e["EventType"] for e in _history(lam, passed_arn)]
    assert ctrl.count("CallbackSucceeded") == 1 and "CallbackFailed" not in ctrl, (
        f"control history event types {ctrl!r}")


def _make_function(ctx, lam, fn: str) -> None:
    """A python durable function whose role may checkpoint only its own executions."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-cbfail-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
        "Resource": f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}:*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="checkpoint", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="checkpoint"), "NoSuchEntity"))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    args = dict(FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=30, MemorySize=256,
                DurableConfig={"ExecutionTimeout": 600, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK})
    for attempt in range(10):
        try:
            lam.create_function(**args)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 9 or err["Code"] != "InvalidParameterValueException" or (
                    "assumed" not in err.get("Message", "")):
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    _poll(lambda: lam.get_function_configuration(FunctionName=fn),
          lambda c: c.get("State") in ("Active", "Failed"), 120, f"function {fn} settles")


def _start(ctx, lam, fn: str, name: str) -> str:
    resp = lam.invoke(FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
                      DurableExecutionName=name, Payload=b"{}")
    arn = resp.get("DurableExecutionArn")
    assert arn, f"durable start answered {resp['StatusCode']!r} with no DurableExecutionArn"
    ctx.on_cleanup(lambda a=arn: _stop_if_running(lam, a))
    assert resp["StatusCode"] == 202, f"durable start answered {resp['StatusCode']!r}"
    return arn


def _stop_if_running(lam, arn: str) -> None:
    """Stop an execution a failed assertion left open, so the function is deleted idle."""
    try:
        status = lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if status == "RUNNING":
        lam.stop_durable_execution(DurableExecutionArn=arn)


def _callback_id(ctx, lam, arn: str) -> str:
    def started():
        for event in _history(lam, arn):
            if event["EventType"] == "CallbackStarted":
                return event["CallbackStartedDetails"]["CallbackId"]
        return None

    return _poll(started, bool, _budget(ctx, 240), "the execution opens its callback")


def _finish(ctx, lam, arn: str) -> dict:
    return _poll(lambda: lam.get_durable_execution(DurableExecutionArn=arn,
                                                   IncludeExecutionData=True),
                 lambda d: d["Status"] not in ("RUNNING",), _budget(ctx, 240),
                 "the execution ends")


def _history(lam, arn: str) -> list:
    events, marker = [], None
    while True:
        args = {"DurableExecutionArn": arn, "IncludeExecutionData": True, "MaxItems": 100}
        if marker:
            args["Marker"] = marker
        try:
            page = lam.get_durable_execution_history(**args)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return []
            raise
        events.extend(page["Events"])
        marker = page.get("NextMarker")
        if not marker:
            return events


def _budget(ctx, cap: float) -> float:
    """``cap`` seconds, held under what the check has left and never below a 30 s floor."""
    left = ctx.time_left()
    return cap if left is None else max(30.0, min(cap, left - 60.0))


def _poll(probe, done, timeout_s: float, what: str):
    """``probe()`` until ``done(result)``; raises naming ``what`` and the last result."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"timed out after {timeout_s:.0f}s until {what}; last={last!r}")
        time.sleep(2)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
