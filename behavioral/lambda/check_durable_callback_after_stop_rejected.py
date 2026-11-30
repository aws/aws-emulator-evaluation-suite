"""durable-callback-after-stop-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-callback-after-stop-rejected"
GROUP = "state-machine"
SERVICES = ["lambda"]

_SOURCE = '''
import json

from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration, WaitForCallbackConfig


def _hand_off(callback_id, callback_context):
    return None


@durable_execution
def lambda_handler(event, context: DurableContext):
    answer = context.wait_for_callback(
        _hand_off, name="sign-off",
        config=WaitForCallbackConfig(timeout=Duration.from_seconds(600)),
    )
    return {"request": event["request"], "answer": json.loads(answer)}
'''

_ROLE_NOT_READY = "The role defined for the function cannot be assumed by Lambda."


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _budget_s(ctx, cap_s: float) -> float:
    return max(5.0, min(cap_s, _time_left(ctx) - 60.0))


def _poll(ctx, read, done, cap_s: float, what: str):
    deadline = time.monotonic() + _budget_s(ctx, cap_s)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen in time; last read {value!r}")
        time.sleep(2)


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


def _make_role(ctx, fn_name: str) -> str:
    """An execution role allowed only to checkpoint this function and write its logs."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-dcb-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    log_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn_name}:*"
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
         "Resource": [fn_arn, f"{fn_arn}:*"]},
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                       "logs:PutLogEvents"], "Resource": log_arn},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="durable-run", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="durable-run"), "NoSuchEntity"))
    return arn


def _make_function(ctx, fn_name: str, role_arn: str) -> None:
    lam = ctx.client("lambda")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    ctx.on_cleanup(lambda: _reap_log_group(ctx.client("logs"), f"/aws/lambda/{fn_name}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn_name, Runtime="python3.13", Role=role_arn,
                Handler="app.lambda_handler", Code={"ZipFile": buf.getvalue()},
                Timeout=60, MemorySize=256,
                DurableConfig={"ExecutionTimeout": 900, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Message"] != _ROLE_NOT_READY or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _history(lam, arn: str) -> list:
    events, marker = [], None
    while True:
        kwargs = {"DurableExecutionArn": arn, "IncludeExecutionData": True, "MaxItems": 1000}
        if marker:
            kwargs["Marker"] = marker
        page = lam.get_durable_execution_history(**kwargs)
        events.extend(page["Events"])
        marker = page.get("NextMarker")
        if not marker:
            return events


def _callback_ids(lam, arn: str) -> list:
    try:
        events = _history(lam, arn)
    except ClientError as exc:
        # The execution becomes readable a moment after the invoke is accepted.
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise
    return [e["CallbackStartedDetails"]["CallbackId"] for e in events
            if e["EventType"] == "CallbackStarted"]


def _status(lam, arn: str) -> str:
    try:
        return lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "NOT_VISIBLE_YET"
        raise


def _refusal(fn) -> tuple:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {got!r}")


def _start(ctx, lam, fn_name: str, request: str) -> tuple:
    resp = lam.invoke(
        FunctionName=fn_name, Qualifier="$LATEST", InvocationType="Event",
        DurableExecutionName=ctx.unique_name("signoff-"),
        Payload=json.dumps({"request": request}).encode(),
    )
    assert resp["StatusCode"] == 202, f"asynchronous durable invoke answered {resp['StatusCode']!r}"
    arn = resp["DurableExecutionArn"]
    ids = _poll(ctx, lambda: _callback_ids(lam, arn), lambda found: bool(found), 120,
                "the callback being issued")
    assert len(ids) == 1, f"expected one callback to be issued, got {ids!r}"
    return arn, ids[0]


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Once a durable execution is stopped, its outstanding callback can no longer be completed:
    the success is refused and the execution stays STOPPED, while a live twin's callback lands.
    """
    lam = ctx.client("lambda")
    fn_name = ctx.unique_name("sim2real-dcb-")
    role_arn = _make_role(ctx, fn_name)
    _make_function(ctx, fn_name, role_arn)
    answer = {"approved": True}

    live_arn, live_cb = _start(ctx, lam, fn_name, "live")
    halted_arn, halted_cb = _start(ctx, lam, fn_name, "halted")
    assert live_cb != halted_cb, "two executions were issued the same callback id"

    lam.send_durable_execution_callback_success(CallbackId=live_cb, Result=json.dumps(answer).encode())
    live = _poll(ctx, lambda: _status(lam, live_arn),
                 lambda s: s in ("SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED"), 120,
                 "the live execution finishing")
    live_detail = lam.get_durable_execution(DurableExecutionArn=live_arn, IncludeExecutionData=True)
    assert live == "SUCCEEDED", f"the answered execution ended {live!r}: {live_detail.get('Error')!r}"
    assert json.loads(live_detail["Result"]) == {"request": "live", "answer": answer}, (
        f"the answered execution returned {live_detail['Result']!r}"
    )

    lam.stop_durable_execution(DurableExecutionArn=halted_arn)
    _poll(ctx, lambda: _status(lam, halted_arn), lambda s: s == "STOPPED", 120,
          "the stopped execution reaching STOPPED")

    got = _refusal(lambda: lam.send_durable_execution_callback_success(
        CallbackId=halted_cb, Result=json.dumps(answer).encode()))
    expected = ("CallbackTimeoutException", "The callback is either timed out or already completed")
    assert got == expected, f"a callback of a stopped execution was refused with {got!r}, expected {expected!r}"

    assert _status(lam, halted_arn) == "STOPPED", "the refused callback moved the stopped execution"
    late = [e["EventType"] for e in _history(lam, halted_arn)
            if e["EventType"] in ("CallbackSucceeded", "ExecutionSucceeded")]
    assert late == [], f"the stopped execution recorded {late!r} after the refused callback"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
