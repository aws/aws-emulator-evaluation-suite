"""durable-execution-started-through-alias-resumes-on-its-starting-version."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-execution-started-through-alias-resumes-on-its-starting-version"
GROUP = "durable-execution"
SERVICES = ["lambda"]

_ALIAS = "live"

# BUILD is substituted per published version. "first" is checkpointed by a step before the
# callback wait; "resumed" is evaluated by whichever code runs after the callback completes.
_HANDLER = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration, WaitForCallbackConfig

BUILD = "__BUILD__"


def _announce(callback_id, callback_context):
    return None


@durable_execution
def handler(event, context: DurableContext):
    first = context.step(lambda _: BUILD, name="record-build")
    reply = context.wait_for_callback(
        _announce, name="hold",
        config=WaitForCallbackConfig(timeout=Duration.from_seconds(240)),
    )
    return {"first": first, "resumed": BUILD, "reply": reply}
'''

_ROLE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": "*"},
        {"Effect": "Allow",
         "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
         "Resource": "*"},
    ],
}

_TERMINAL = ("SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED")

# A CallbackId is base64 text (the model's CallbackId pattern, 1 to 1024 characters).
_CALLBACK_ID = re.compile(r"[A-Za-z0-9+/]{1,1022}={0,2}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 40.0) -> None:
    """Delete ``name`` until ``reads`` consecutive reads find it absent; a late flush recreates it."""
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


def _zip(build: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _HANDLER.replace("__BUILD__", build))
    return buf.getvalue()


def _wait_s(ctx, cap_s: float) -> float:
    """``cap_s``, cut to leave a minute for cleanup when the runner sets a budget."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(10.0, min(cap_s, left - 60.0))


def _role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-dpin-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="durable-run",
                        PolicyDocument=json.dumps(_ROLE_POLICY))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="durable-run"), "NoSuchEntity"))
    return arn


def _function(ctx, lam, logs, role_arn: str) -> str:
    fn = ctx.unique_name("sim2real-dpin-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(8):
        try:
            created = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _zip("one")}, Timeout=60, Publish=True,
                DurableConfig={"ExecutionTimeout": 600, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A just-created role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    assert created["Version"] == "1", f"CreateFunction with Publish published {created['Version']!r}"
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, Qualifier="1", WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return fn


def _start(ctx, lam, fn: str, version: str) -> str:
    started = lam.invoke(
        FunctionName=fn, Qualifier=_ALIAS, InvocationType="Event", Payload=b"{}",
        DurableExecutionName=ctx.unique_name("sim2real-dpin-run-"),
    )
    assert started["StatusCode"] == 202, f"asynchronous durable Invoke answered {started['StatusCode']!r}"
    arn = started["DurableExecutionArn"]
    # The execution ARN names the version the alias resolved to, then the run's name and id.
    form = (rf"arn:aws:lambda:{re.escape(ctx.region)}:{ctx.account}:function:{re.escape(fn)}:"
            rf"{version}/durable-execution/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+")
    assert isinstance(arn, str) and re.fullmatch(form, arn), (
        f"asynchronous durable Invoke through the alias answered DurableExecutionArn {arn!r}; "
        f"expected the durable-execution ARN of version {version}")
    ctx.on_cleanup(_teardown(lambda: lam.stop_durable_execution(DurableExecutionArn=arn),
                             "ResourceNotFoundException"))
    return arn


def _callback_id(ctx, lam, arn: str) -> str:
    """The CallbackId the execution's history reports once it waits on its callback."""
    deadline = time.monotonic() + _wait_s(ctx, 180)
    while True:
        try:
            events = lam.get_durable_execution_history(DurableExecutionArn=arn)["Events"]
        except ClientError as exc:
            # A just-started execution may not be readable yet.
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            events = []
        for ev in events:
            details = ev.get("CallbackStartedDetails") or {}
            if "CallbackId" in details:
                callback_id = details["CallbackId"]
                assert isinstance(callback_id, str) and _CALLBACK_ID.fullmatch(callback_id), (
                    f"CallbackStartedDetails.CallbackId is {callback_id!r}; expected base64 text")
                return callback_id
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the execution never reported a started callback; event types "
                f"{[ev.get('EventType') for ev in events]!r}")
        time.sleep(2)


def _settled(ctx, lam, arn: str) -> dict:
    deadline = time.monotonic() + _wait_s(ctx, 120)
    while True:
        desc = lam.get_durable_execution(DurableExecutionArn=arn, IncludeExecutionData=True)
        if desc["Status"] in _TERMINAL:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"the execution is still {desc['Status']!r} after its callback")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A durable execution started through an alias stays on the version it started on: after the
    alias moves to a new version mid-wait it resumes on the old code, while a new run gets the new.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-invoking.html
    """
    lam = ctx.client("lambda")
    fn = _function(ctx, lam, ctx.client("logs"), _role(ctx, ctx.client("iam")))
    lam.create_alias(FunctionName=fn, Name=_ALIAS, FunctionVersion="1")

    held = _start(ctx, lam, fn, "1")
    held_callback = _callback_id(ctx, lam, held)

    updated = lam.update_function_code(FunctionName=fn, ZipFile=_zip("two"), Publish=True)
    assert updated["Version"] == "2", f"UpdateFunctionCode with Publish published {updated['Version']!r}"
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=fn, Qualifier="2", WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    moved = lam.update_alias(FunctionName=fn, Name=_ALIAS, FunctionVersion="2")
    assert moved["FunctionVersion"] == "2", f"the alias points at {moved['FunctionVersion']!r}"

    lam.send_durable_execution_callback_success(
        CallbackId=held_callback, Result=b"go")
    done = _settled(ctx, lam, held)
    assert (done["Status"], done.get("Version")) == ("SUCCEEDED", "1"), (
        f"the held execution ended {done['Status']!r} on version {done.get('Version')!r} "
        f"with error {done.get('Error')!r}; expected SUCCEEDED on version 1")
    assert json.loads(done["Result"]) == {"first": "one", "resumed": "one", "reply": "go"}, (
        f"the held execution resumed on other code: {done['Result']!r}")

    fresh = _start(ctx, lam, fn, "2")
    lam.send_durable_execution_callback_success(
        CallbackId=_callback_id(ctx, lam, fresh), Result=b"go")
    later = _settled(ctx, lam, fresh)
    assert (later["Status"], later.get("Version")) == ("SUCCEEDED", "2"), (
        f"a run started after the alias moved ended {later['Status']!r} on version "
        f"{later.get('Version')!r}; expected SUCCEEDED on version 2")
    assert json.loads(later["Result"]) == {"first": "two", "resumed": "two", "reply": "go"}, (
        f"a run started after the alias moved returned {later['Result']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
