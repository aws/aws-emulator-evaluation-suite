"""durable-execution-pause-repeated-with-same-token-pauses-once."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-execution-pause-repeated-with-same-token-pauses-once"
GROUP = "durable-executions"
SERVICES = ["lambda"]

# The handler parks on one callback and returns the JSON it is answered with.
_HANDLER = '''
import json

from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration, WaitForCallbackConfig


def _noop(callback_id, callback_context):
    return None


@durable_execution
def handler(event, context: DurableContext):
    reply = context.wait_for_callback(
        _noop, name="hold",
        config=WaitForCallbackConfig(timeout=Duration.from_seconds(600)),
    )
    return {"reply": json.loads(reply)}
'''

_TERMINAL = {"SUCCEEDED", "FAILED", "STOPPED", "TIMED_OUT"}
_ASSUME_NOT_READY = "The role defined for the function cannot be assumed by Lambda."


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 10, interval_s: float = 2.0,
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


def _wait_for(ctx, probe, what: str, cap_s: float = 180.0):
    """Poll ``probe`` until it returns something truthy; raise naming ``what`` at the deadline."""
    left = ctx.time_left()
    limit = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    end = time.monotonic() + limit
    last = None
    while time.monotonic() < end:
        last = probe()
        if last:
            return last
        time.sleep(2)
    raise AssertionError(f"timed out waiting for {what}; last observation {last!r}")


def _refusal(call) -> tuple:
    """``(code, message)`` of the error ``call`` raises; a success raises AssertionError."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _durable_function(ctx, lam, name: str) -> None:
    """A durable Python function whose role may checkpoint it and write its logs, nothing more."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-dpau-r-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{name}"
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
         "Resource": [fn_arn, f"{fn_arn}:*"]},
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{name}:*"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="checkpoint", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="checkpoint"), "NoSuchEntity"))

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _HANDLER)
    ctx.on_cleanup(lambda: _reap_log_group(ctx.client("logs"), f"/aws/lambda/{name}"))
    delay = 1.0
    for attempt in range(1, 11):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="main.handler",
                Code={"ZipFile": archive.getvalue()}, Timeout=30, MemorySize=128,
                DurableConfig={"ExecutionTimeout": 900, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM has propagated it.
            if exc.response["Error"]["Message"] != _ASSUME_NOT_READY or attempt == 10:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 10.0)
    ctx.on_cleanup(lambda: _delete_function(lam, name))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _status_of(lam, arn: str):
    """The execution's status, or None while it is not readable."""
    try:
        return lam.get_durable_execution(DurableExecutionArn=arn, IncludeExecutionData=False)["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _delete_function(lam, name: str, reads: int = 30) -> None:
    """Delete the function and wait until a read no longer finds it."""
    try:
        lam.delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for _ in range(reads):
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(1)
    raise AssertionError(f"the deleted function was still readable after {reads} reads")


def _stop_and_settle(lam, arn: str) -> None:
    """Stop the execution if it is still open, then wait until it is terminal or gone."""
    status = _status_of(lam, arn)
    if status is not None and status not in _TERMINAL and status != "DELETING":
        lam.stop_durable_execution(DurableExecutionArn=arn)
    for _ in range(30):
        status = _status_of(lam, arn)
        if status is None or status in _TERMINAL:
            return
        time.sleep(2)
    raise AssertionError(f"the execution was still {status!r} after 30 reads in cleanup")


def _callback_started(lam, arn: str) -> bool:
    try:
        events = lam.get_durable_execution_history(DurableExecutionArn=arn, MaxItems=100)["Events"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return False
        raise
    return any(e["EventType"] == "CallbackStarted" for e in events)


def _events(lam, arn: str) -> list:
    """Every history event of the execution, following the marker."""
    out, marker = [], None
    for _ in range(20):
        kw = {"DurableExecutionArn": arn, "MaxItems": 500}
        if marker:
            kw["Marker"] = marker
        page = lam.get_durable_execution_history(**kw)
        out.extend(page["Events"])
        marker = page.get("NextMarker")
        if not marker:
            return out
    raise AssertionError("execution history did not end within 20 pages")


def _callback_id(lam, arn: str) -> str:
    ids = [e["CallbackStartedDetails"]["CallbackId"] for e in _events(lam, arn)
           if e["EventType"] == "CallbackStarted"]
    assert len(ids) == 1, f"expected one issued callback, found {len(ids)}"
    return ids[0]


def _kinds(lam, arn: str, kind: str) -> int:
    return sum(1 for e in _events(lam, arn) if e["EventType"] == kind)


def _finished(lam, arn: str):
    """The terminal status once the execution has one, else None."""
    status = _status_of(lam, arn)
    return status if status in _TERMINAL else None


def _launch(ctx, lam, fn: str) -> str:
    started = lam.invoke(
        FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
        DurableExecutionName=ctx.unique_name("dpr-x-"), Payload=b"{}",
    )
    assert started["StatusCode"] == 202, f"durable async invoke answered {started['StatusCode']!r}"
    arn = started["DurableExecutionArn"]
    ctx.on_cleanup(lambda: _stop_and_settle(lam, arn))
    _wait_for(ctx, lambda: _callback_started(lam, arn), "the execution to park on its callback")
    return arn


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An identical repeat of PauseDurableExecution under the same client token succeeds with no
    second pause, while another token or reason is refused as already paused; the first request's
    reason and ExecutionTimeoutPaused hold, and once resumed the parked callback ends the run.
    """
    lam = ctx.client("lambda")
    fn = ctx.unique_name("sim2real-dpau-")
    _durable_function(ctx, lam, fn)
    arn = _launch(ctx, lam, fn)

    token = ctx.unique_name("pause-tok-")[:64]
    reason = "downstream maintenance window"
    pause = {"ClientToken": token, "Reason": reason, "ExecutionTimeoutPaused": False}
    lam.pause_durable_execution(DurableExecutionArn=arn, **pause)
    _wait_for(ctx, lambda: _status_of(lam, arn) == "PAUSED", "the execution to reach PAUSED")

    repeat = lam.pause_durable_execution(DurableExecutionArn=arn, **pause)
    assert repeat["ResponseMetadata"]["HTTPStatusCode"] == 202, (
        f"the identical repeat pause answered {repeat['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    assert sorted(k for k in repeat if k != "ResponseMetadata") == [], (
        f"the repeat pause returned members {sorted(repeat)!r}"
    )

    # The token, not the PAUSED state, is what lets the repeat through: another token is refused.
    already = ("ResourceConflictException", "Durable Execution is already paused.")
    other_token = ctx.unique_name("pause-alt-")[:64]
    got = _refusal(lambda: lam.pause_durable_execution(
        DurableExecutionArn=arn, **{**pause, "ClientToken": other_token}))
    assert got == already, f"a pause under another token gave {got!r}, expected {already!r}"
    got = _refusal(lambda: lam.pause_durable_execution(
        DurableExecutionArn=arn, **{**pause, "Reason": "a different reason"}))
    assert got == already, f"the token reused with another reason gave {got!r}, expected {already!r}"

    paused = lam.get_durable_execution(DurableExecutionArn=arn, IncludeExecutionData=True)
    assert paused["Status"] == "PAUSED", f"after the repeat pause the status is {paused['Status']!r}"
    details = paused.get("PauseDetails")
    assert details is not None, f"a PAUSED execution carried no PauseDetails: {sorted(paused)!r}"
    assert details.get("Reason") == reason, (
        f"PauseDetails.Reason is {details.get('Reason')!r}, expected the first request's {reason!r}"
    )
    assert details.get("ExecutionTimeoutPaused") is False, (
        f"ExecutionTimeoutPaused read {details.get('ExecutionTimeoutPaused')!r}, the first request set False"
    )
    pauses = _kinds(lam, arn, "ExecutionPaused")
    assert pauses == 1, f"four pause requests recorded {pauses} ExecutionPaused events"

    lam.resume_durable_execution(DurableExecutionArn=arn)
    _wait_for(ctx, lambda: _status_of(lam, arn) == "RUNNING", "the execution to run again")
    running = lam.get_durable_execution(DurableExecutionArn=arn, IncludeExecutionData=True)
    assert "PauseDetails" not in running, f"a resumed execution still reports {running['PauseDetails']!r}"

    answer = {"approved": "yes", "by": "operator"}
    lam.send_durable_execution_callback_success(
        CallbackId=_callback_id(lam, arn), Result=json.dumps(answer).encode())
    final = _wait_for(ctx, lambda: _finished(lam, arn),
                      "the resumed execution to finish")
    done = lam.get_durable_execution(DurableExecutionArn=arn, IncludeExecutionData=True)
    assert final == "SUCCEEDED", f"the resumed execution ended {final!r}: {done.get('Error')!r}"
    assert json.loads(done["Result"]) == {"reply": answer}, f"the run returned {done['Result']!r}"
    assert _kinds(lam, arn, "ExecutionPaused") == 1, "a later event added a second pause"
    assert _kinds(lam, arn, "ExecutionResumed") == 1, "the history did not record one resume"

    # A durable function's delete completes in the background; its log group is reaped only after.
    _delete_function(lam, fn, reads=150)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
