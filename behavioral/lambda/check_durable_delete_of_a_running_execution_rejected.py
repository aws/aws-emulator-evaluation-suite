"""durable-delete-of-a-running-execution-rejected."""
from __future__ import annotations

import datetime
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-delete-of-a-running-execution-rejected"
GROUP = "durable-execution"
SERVICES = ["lambda"]

# The function waits on one callback and returns the payload that completed it.
_SOURCE = '''
import json

from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration, WaitForCallbackConfig


def _publish(callback_id, waiting):
    return None


@durable_execution
def handler(event, context: DurableContext):
    answer = context.wait_for_callback(
        _publish, name="gate",
        config=WaitForCallbackConfig(timeout=Duration.from_seconds(240)))
    return {"tag": event["tag"], "answer": json.loads(answer)}
'''
_TERMINAL = {"SUCCEEDED", "FAILED", "STOPPED", "TIMED_OUT"}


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


def _reap_log_group(logs, name: str, *, reads: int = 3, budget_s: float = 120.0) -> None:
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
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(2)


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("gate.py", _SOURCE)
    return buf.getvalue()


def _role(ctx, name: str) -> str:
    """An execution role that may write to an existing log group and make durable checkpoints."""
    iam = ctx.client("iam")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": "*",
         "Action": ["logs:CreateLogStream", "logs:PutLogEvents"]},
        {"Effect": "Allow", "Resource": "*",
         "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"]}]}
    iam.put_role_policy(RoleName=name, PolicyName="durable-run", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="durable-run"), "NoSuchEntity"))
    # fixed-wait: IAM exposes no propagation signal; creation below also retries while unassumable.
    time.sleep(8)
    return arn


def _function(ctx, lam, fn: str, role_arn: str) -> None:
    """CreateFunction with a durable config, retried only while the new role is not assumable."""
    pause = 2.0
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Handler="gate.handler", Role=role_arn,
                Code={"ZipFile": _zip()}, Timeout=30, MemorySize=128,
                DurableConfig={"ExecutionTimeout": 300, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidParameterValueException"
                    or "cannot be assumed" not in err.get("Message", "") or attempt == 9):
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _stop_if_open(lam, arn: str) -> None:
    """Stop the execution unless it already ended, so no wait outlives the check."""
    try:
        status = lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if status not in _TERMINAL:
        lam.stop_durable_execution(DurableExecutionArn=arn)


def _start(ctx, lam, fn: str, tag: str) -> str:
    out = lam.invoke(FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
                     DurableExecutionName=ctx.unique_name(f"{tag}-"),
                     Payload=json.dumps({"tag": tag}).encode())
    assert out["StatusCode"] == 202, f"the asynchronous start answered {out['StatusCode']!r}"
    arn = out["DurableExecutionArn"]
    ctx.on_cleanup(lambda a=arn: _stop_if_open(lam, a))
    return arn


def _history(lam, arn: str) -> list:
    events, marker = [], None
    while True:
        page = lam.get_durable_execution_history(
            DurableExecutionArn=arn, **({"Marker": marker} if marker else {}))
        events.extend(page.get("Events", []))
        marker = page.get("NextMarker")
        if not marker:
            return events


def _callback_id(lam, arn: str, budget_s: float = 90.0) -> str:
    """The CallbackId the history names once the execution is waiting on its callback."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            for event in _history(lam, arn):
                found = event.get("CallbackStartedDetails", {}).get("CallbackId")
                if found:
                    return found
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"no callback was started within {budget_s}s")
        time.sleep(2)


def _status(lam, arn: str, wanted: str, budget_s: float = 120.0) -> dict:
    """GetDurableExecution once its Status is ``wanted``; a terminal other status fails at once."""
    deadline = time.monotonic() + budget_s
    while True:
        got = lam.get_durable_execution(DurableExecutionArn=arn)
        if got["Status"] == wanted:
            return got
        if got["Status"] in _TERMINAL:
            raise AssertionError(f"execution ended {got['Status']!r} while awaiting {wanted!r}: "
                                 f"{got.get('Error')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {got['Status']!r} after {budget_s}s, "
                                 f"awaiting {wanted!r}")
        time.sleep(2)


def _refusal(call) -> tuple:
    """(code, HTTP status, message) of the refusal ``call`` raises; a success raises."""
    try:
        answered = call()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"].get("Message", ""))
    raise AssertionError(f"the call was expected to be refused but answered {answered!r}")


def _delete_ended(lam, arn: str) -> dict:
    """DeleteDurableExecution, retried with backoff while a just-ended status settles."""
    pause = 1.0
    for attempt in range(10):
        try:
            return lam.delete_durable_execution(DurableExecutionArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceConflictException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
    raise AssertionError("unreachable")


def _gone(lam, arn: str, budget_s: float = 120.0) -> tuple:
    """The refusal GetDurableExecution answers once the deletion has finished."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            got = lam.get_durable_execution(DurableExecutionArn=arn)
        except ClientError as exc:
            return (exc.response["Error"]["Code"],
                    exc.response["ResponseMetadata"]["HTTPStatusCode"],
                    exc.response["Error"].get("Message", ""))
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still reads {got['Status']!r} {budget_s}s after delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """DeleteDurableExecution on an execution still waiting on a callback is refused and leaves it
    running to completion; once it has succeeded the identical delete is accepted.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-delete.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-behav-ddelrun-")
    role_arn = _role(ctx, fn)
    group = f"/aws/lambda/{fn}"
    # The check owns the log group and the role cannot create one, so a late flush cannot revive it.
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    _function(ctx, lam, fn, role_arn)

    arn = _start(ctx, lam, fn, "live")
    callback = _callback_id(lam, arn)
    assert lam.get_durable_execution(DurableExecutionArn=arn)["Status"] == "RUNNING", (
        "the waiting execution no longer reads RUNNING"
    )

    got = _refusal(lambda: lam.delete_durable_execution(DurableExecutionArn=arn))
    want = ("ResourceConflictException", 409,
            "Durable Execution is not in a terminal state and cannot be deleted.")
    assert got == want, f"delete of a running execution: expected {want!r}, got {got!r}"

    kept = lam.get_durable_execution(DurableExecutionArn=arn)
    assert kept["Status"] == "RUNNING", f"the refused delete moved the execution to {kept['Status']!r}"
    assert any("CallbackStartedDetails" in e for e in _history(lam, arn)), (
        "the refused delete removed the execution's history"
    )
    lam.send_durable_execution_callback_success(CallbackId=callback, Result=b'"kept"')
    done = _status(lam, arn, "SUCCEEDED")
    assert json.loads(done["Result"]) == {"tag": "live", "answer": "kept"}, (
        f"the execution that survived the refused delete returned {done.get('Result')!r}"
    )

    accepted = _delete_ended(lam, arn)
    stamp = accepted.get("DeletionRequestTimestamp")
    assert isinstance(stamp, datetime.datetime), (
        f"the accepted delete must carry a DeletionRequestTimestamp datetime, got {stamp!r}"
    )
    got = _gone(lam, arn)
    want = ("ResourceNotFoundException", 404, "Durable Execution does not exist")
    assert got == want, f"read after the accepted delete: expected {want!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
