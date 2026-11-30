"""durable-callback-success-after-execution-stopped-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-callback-success-after-execution-stopped-rejected"
GROUP = "durable-callbacks"
SERVICES = ["lambda"]

#: How long the execution may take to reach its callback, and then to finish after it.
CALLBACK_WAIT_S = 240
FINISH_WAIT_S = 180

_HANDLER = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration, WaitForCallbackConfig


def _hand_out(callback_id, step_context):
    return None


@durable_execution
def handler(event, context: DurableContext):
    answer = context.wait_for_callback(
        _hand_out, name="approval",
        config=WaitForCallbackConfig(timeout=Duration.from_seconds(600)))
    return {"empty": not answer, "kind": type(answer).__name__}
'''

_ROLE_POLICY = "AWSLambdaBasicDurableExecutionRolePolicy"
_DONE = ("SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED")
#: The modelled CallbackId alphabet: base64 text of 1 to 1024 characters.
_CALLBACK_ID = re.compile(r"[A-Za-z0-9+/]+={0,2}")


def _role_policy_document(ctx) -> str:
    """The statements of the AWS-managed AWSLambdaBasicDurableExecutionRolePolicy policy, as an inline policy."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "logs:CreateLogGroup",
                    "logs:CreateLogStream",
                    "logs:PutLogEvents",
                    "lambda:CheckpointDurableExecution",
                    "lambda:GetDurableExecutionState"
                ],
                "Resource": "*"
            }
        ]
    })


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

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
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads")
            time.sleep(interval_s)


def _until(read, ok, budget_s: float, what: str):
    """Read until ``ok(value)``; on timeout raise, quoting the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("flow.py", source)
    return buf.getvalue()


def _durable_function(ctx, lam, iam, logs) -> str:
    """A durable function on its own role, Active and ready to invoke."""
    role = ctx.unique_name("sim2real-behav-dcst-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=_ROLE_POLICY,
                        PolicyDocument=_role_policy_document(ctx))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=_ROLE_POLICY),
                             "NoSuchEntity"))
    fn = ctx.unique_name("sim2real-behav-dcst-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="flow.handler",
                Code={"ZipFile": _zip(_HANDLER)}, Timeout=30, MemorySize=256,
                DurableConfig={"ExecutionTimeout": 900, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "role" not in err["Message"]:
                raise
            # IAM propagation exposes no condition to poll.
            time.sleep(min(2 ** attempt, 15))
    else:
        raise AssertionError("Lambda never accepted the new execution role")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 90})
    return fn


def _waiting_callback(lam, arn: str) -> str:
    """The CallbackId the execution history names once the execution waits on it."""

    def read():
        try:
            events = lam.get_durable_execution_history(DurableExecutionArn=arn)["Events"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return None
            raise
        found = [e["CallbackStartedDetails"]["CallbackId"] for e in events
                 if "CallbackId" in e.get("CallbackStartedDetails", {})]
        return found[0] if found else None

    callback_id = _until(read, lambda v: v is not None, CALLBACK_WAIT_S, "the callback wait")
    assert isinstance(callback_id, str) and 1 <= len(callback_id) <= 1024 and (
        _CALLBACK_ID.fullmatch(callback_id)), (
        f"the history's CallbackId is not 1..1024 base64 characters ({len(str(callback_id))} chars)")
    return callback_id


def _event_types(lam, arn: str) -> list:
    """Every EventType in the execution's history, across its pages."""
    kinds, marker = [], None
    for _ in range(20):
        page = lam.get_durable_execution_history(
            DurableExecutionArn=arn, **({"Marker": marker} if marker else {}))
        kinds += [e["EventType"] for e in page["Events"]]
        marker = page.get("NextMarker")
        if not marker:
            return kinds
    raise AssertionError("the execution history did not end within 20 pages")


def _start(ctx, lam, fn: str, label: str) -> str:
    """Start one durable execution; its stop is registered at once."""
    run_name = ctx.unique_name(label)
    arn = lam.invoke(FunctionName=fn, Qualifier="$LATEST", InvocationType="Event", Payload=b"{}",
                     DurableExecutionName=run_name)["DurableExecutionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.stop_durable_execution(DurableExecutionArn=arn),
                             "ResourceNotFoundException"))
    arn_form = (rf"arn:[a-zA-Z0-9-]+:lambda:{re.escape(ctx.region)}:{ctx.account}:function:"
                rf"{re.escape(fn)}:\$LATEST/durable-execution/{re.escape(run_name)}/[a-zA-Z0-9_-]+")
    assert re.fullmatch(arn_form, arn), (
        f"the {label} DurableExecutionArn does not name this function's $LATEST and execution name")
    return arn


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; an accepted call raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the callback was accepted, answering {out!r}")


def _finished(lam, arn: str) -> dict:
    return _until(
        lambda: lam.get_durable_execution(DurableExecutionArn=arn, IncludeExecutionData=True),
        lambda e: e["Status"] in _DONE, FINISH_WAIT_S, "a terminal execution status")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Once its execution is stopped, a waiting callback refuses a success and the execution stays
    STOPPED, while the same success on a twin execution still waiting resumes and completes it.
    """
    lam = ctx.client("lambda")
    fn = _durable_function(ctx, lam, ctx.client("iam"), ctx.client("logs"))

    halted = _start(ctx, lam, fn, "halted-")
    twin = _start(ctx, lam, fn, "twin-")
    halted_cb = _waiting_callback(lam, halted)
    twin_cb = _waiting_callback(lam, twin)

    lam.stop_durable_execution(DurableExecutionArn=halted)
    stopped = _finished(lam, halted)
    assert stopped["Status"] == "STOPPED", f"the stopped execution reads {stopped['Status']!r}"

    got = _refusal(lambda: lam.send_durable_execution_callback_success(
        CallbackId=halted_cb, Result=b'"go"'))
    assert got == ("CallbackTimeoutException",
                   "The callback is either timed out or already completed"), (
        f"a success callback for the stopped execution answered {got!r}")

    lam.send_durable_execution_callback_success(CallbackId=twin_cb, Result=b'"go"')
    final = _finished(lam, twin)
    assert final["Status"] == "SUCCEEDED", (
        f"the twin execution must finish on its callback; it is {final['Status']!r} "
        f"with error {final.get('Error')!r}")
    returned = json.loads(final["Result"])
    assert returned == {"empty": False, "kind": "str"}, (
        f"the twin must resume with the callback's string answer; it returned {returned!r}")
    twin_events = _event_types(lam, twin)
    assert "CallbackSucceeded" in twin_events, (
        f"the twin's history records no CallbackSucceeded event: {sorted(set(twin_events))!r}")

    # The twin finishing bounds how long a resume of the halted execution would take.
    after = lam.get_durable_execution(DurableExecutionArn=halted)
    assert after["Status"] == "STOPPED", (
        f"the refused callback moved the stopped execution to {after['Status']!r}")
    halted_events = _event_types(lam, halted)
    assert "CallbackSucceeded" not in halted_events, (
        "the stopped execution's history records a CallbackSucceeded event after the refusal")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
