"""durable-callback-heartbeat-lapse-records-callback-timed-out-event."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-callback-heartbeat-lapse-records-callback-timed-out-event"
GROUP = "durable-callbacks"
SERVICES = ["lambda"]

_HEARTBEAT_S = 6
_CALLBACK_TIMEOUT_S = 300
_CALLBACK_NAME = "await-approval"

_DURABLE_SOURCE = f'''
from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import CallbackConfig, Duration


def _is_callback_error(exc):
    return any(k.__name__ == "CallbackError" for k in type(exc).__mro__)


@durable_execution
def handler(event, context: DurableContext):
    cb = context.create_callback(
        name="{_CALLBACK_NAME}",
        config=CallbackConfig(
            timeout=Duration.from_seconds({_CALLBACK_TIMEOUT_S}),
            heartbeat_timeout=Duration.from_seconds({_HEARTBEAT_S}),
        ),
    )
    try:
        value = cb.result()
    except Exception as exc:
        if not _is_callback_error(exc):
            raise
        return {{"outcome": "lapsed", "order": event["order"]}}
    return {{"outcome": "answered", "value": value}}
'''


def _budget_s(ctx, cap: float) -> float:
    """A wait bound that fits inside what is left of the check's own budget."""
    left = ctx.time_left()
    if left is None:
        left = cap + 60.0
    return max(15.0, min(cap, left - 60.0))


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("durable_app.py", _DURABLE_SOURCE)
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
                    budget_s: float = 120.0) -> None:
    """Delete ``name`` until several consecutive reads find it gone; late log flushes recreate it."""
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


def _execution_role(ctx, fn_name: str) -> str:
    """A role whose inline policy grants logging and this function's own checkpoint calls."""
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    role_name = ctx.unique_name("sim2real-dcbrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    fn_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    log_arn = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn_name}"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["logs:CreateLogGroup"], "Resource": log_arn},
            {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": f"{log_arn}:*"},
            {"Effect": "Allow",
             "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
             "Resource": [fn_arn, f"{fn_arn}:*"]},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="durable-run", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="durable-run"), "NoSuchEntity"))
    return role_arn


def _create_durable_function(ctx, lam, fn_name: str, role_arn: str) -> None:
    # A fresh role is not assumable at once; CreateFunction says so with this code until it is.
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn_name, Runtime="python3.13", Role=role_arn,
                Handler="durable_app.handler", Code={"ZipFile": _package()}, Timeout=30,
                DurableConfig={"ExecutionTimeout": 900, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {got!r}")


def _history(lam, arn: str) -> list:
    events: list = []
    kwargs = {"DurableExecutionArn": arn, "IncludeExecutionData": True}
    while True:
        page = lam.get_durable_execution_history(**kwargs)
        events.extend(page["Events"])
        if not page.get("NextMarker"):
            return events
        kwargs["Marker"] = page["NextMarker"]


def _wait_terminal(ctx, lam, arn: str) -> dict:
    deadline = time.monotonic() + _budget_s(ctx, 420.0)
    status = None
    while True:
        try:
            got = lam.get_durable_execution(DurableExecutionArn=arn, IncludeExecutionData=True)
        except ClientError as exc:
            # An execution started asynchronously becomes readable shortly after the start.
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            got = None
        if got is not None:
            status = got["Status"]
            if status in ("SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED"):
                return got
        if time.monotonic() > deadline:
            raise AssertionError(f"durable execution still {status!r} when the wait ran out")
        time.sleep(2)


# timing:real-time — workflow: 6 s https://docs.aws.amazon.com/durable-execution/sdk-reference/operations/callback/
@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A callback that receives no heartbeat within its heartbeat timeout ends as a CallbackTimedOut
    history event for that callback, and the handler sees the lapse and completes the execution.

    Reference: https://docs.aws.amazon.com/durable-execution/sdk-reference/operations/callback/
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn_name = ctx.unique_name("sim2real-dcb-")
    role_arn = _execution_role(ctx, fn_name)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    _create_durable_function(ctx, lam, fn_name, role_arn)

    order = ctx.unique_name("ord-")
    exec_name = ctx.unique_name("sim2real-dcbx-")
    started = lam.invoke(
        FunctionName=fn_name, Qualifier="$LATEST", InvocationType="Event",
        DurableExecutionName=exec_name, Payload=json.dumps({"order": order}).encode(),
    )
    assert started["StatusCode"] == 202, f"asynchronous start answered {started['StatusCode']!r}"
    arn = started["DurableExecutionArn"]
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    arn_shape = (
        rf"arn:{re.escape(partition)}:lambda:{re.escape(ctx.region)}:{ctx.account}:function:"
        rf"{re.escape(fn_name)}:\$LATEST/durable-execution/{re.escape(exec_name)}/[A-Za-z0-9_-]+"
    )
    assert re.fullmatch(arn_shape, arn), (
        "the execution ARN should be arn:<partition>:lambda:<region>:<account>:function:<function>"
        f":$LATEST/durable-execution/<execution name>/<id> for this call; got {len(arn)} characters "
        f"with {arn.count(':')} colons and {arn.count('/')} slashes"
    )

    final = _wait_terminal(ctx, lam, arn)
    assert final["Status"] == "SUCCEEDED", (
        f"the handler handles the lapsed callback, so the execution should succeed; got "
        f"{final['Status']!r} with error {final.get('Error')!r}"
    )
    result = json.loads(final["Result"])
    assert result == {"outcome": "lapsed", "order": order}, (
        f"the handler should have observed the callback lapse; result was {result!r}"
    )

    events = _history(lam, arn)
    types = [e["EventType"] for e in events]
    named = [e for e in events if e.get("Name") == _CALLBACK_NAME]
    assert [e["EventType"] for e in named] == ["CallbackStarted", "CallbackTimedOut"], (
        f"events of the callback should be CallbackStarted then CallbackTimedOut; got "
        f"{[e['EventType'] for e in named]!r} in history {types!r}"
    )
    begun, lapsed = named
    assert begun["Id"] == lapsed["Id"], "the timeout event names a different operation than the callback"
    assert lapsed["EventId"] > begun["EventId"], (
        f"event ids should increase: started {begun['EventId']!r}, timed out {lapsed['EventId']!r}"
    )
    details = begun["CallbackStartedDetails"]
    callback_id = details.get("CallbackId")
    assert isinstance(callback_id, str) and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", callback_id), (
        "the started callback should carry a non-empty base64 CallbackId; got "
        f"{type(callback_id).__name__} of length {len(callback_id or '')}"
    )
    assert (details.get("HeartbeatTimeout"), details.get("Timeout")) == (
        _HEARTBEAT_S, _CALLBACK_TIMEOUT_S), (
        f"the started callback should carry its configured timeouts; got {details!r}"
    )
    error_type = lapsed["CallbackTimedOutDetails"]["Error"]["Payload"].get("ErrorType")
    assert error_type == "Callback.Heartbeat", (
        f"a lapse of the heartbeat, not of the {_CALLBACK_TIMEOUT_S} s timeout, should be reported; "
        f"ErrorType was {error_type!r}"
    )
    assert types[-1] == "ExecutionSucceeded", f"history should end in ExecutionSucceeded; got {types!r}"
    assert "CallbackSucceeded" not in types and "CallbackFailed" not in types, (
        f"no one answered the callback, yet history holds {types!r}"
    )

    refused = _refusal(lambda: lam.send_durable_execution_callback_success(
        CallbackId=callback_id, Result=b"{}"))
    assert refused == ("CallbackTimeoutException",
                       "The callback is either timed out or already completed"), (
        f"answering the lapsed callback should be refused; got {refused!r}"
    )
    after = [e["EventType"] for e in _history(lam, arn)]
    assert after == types, f"a refused late answer changed the history from {types!r} to {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
