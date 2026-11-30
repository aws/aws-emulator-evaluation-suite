"""durable-history-reports-callback-timeout-error-type."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-history-reports-callback-timeout-error-type"
GROUP = "durable-execution"
SERVICES = ["lambda"]

_DURABLE_POLICIES = (
    "AWSLambdaBasicExecutionRole",
    "AWSLambdaBasicDurableExecutionRolePolicy",
)

# The first callback is answered by the caller; the second is left to expire after 3 seconds.
_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration, WaitForCallbackConfig


def _hand_off(callback_id, *rest):
    return None


@durable_execution
def handler(event, context: DurableContext):
    signed = context.wait_for_callback(
        _hand_off, name="await-signature",
        config=WaitForCallbackConfig(timeout=Duration.from_seconds(300)),
    )
    if isinstance(signed, bytes):
        signed = signed.decode()
    try:
        context.wait_for_callback(
            _hand_off, name="await-receipt",
            config=WaitForCallbackConfig(timeout=Duration.from_seconds(3)),
        )
    except Exception:
        return {"signed": signed, "receipt": "expired"}
    return {"signed": signed, "receipt": "arrived"}
'''


_INLINE_DOCUMENTS = {
    "AWSLambdaBasicDurableExecutionRolePolicy": {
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
    }
}


_MANAGED_POLICY_ARNS = {"AWSLambdaBasicExecutionRole": "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"}

def _inline_document(ctx, name: str) -> str:
    """The statements of the AWS-managed policy `name`, as an inline policy document."""
    partition = "aws-cn" if ctx.region.startswith("cn-") else "aws-us-gov" if ctx.region.startswith("us-gov-") else "aws"
    return json.dumps(_INLINE_DOCUMENTS[name]).replace("arn:aws:", f"arn:{partition}:")

def _grant_policy(iam, ctx, role: str, name: str) -> None:
    """Attach ``name`` by ARN when it is a common AWS-managed service-role policy, else put it inline."""
    if name in _MANAGED_POLICY_ARNS:
        iam.attach_role_policy(RoleName=role, PolicyArn=_MANAGED_POLICY_ARNS[name])
    else:
        iam.put_role_policy(RoleName=role, PolicyName=name, PolicyDocument=_inline_document(ctx, name))


def _revoke_policy(iam, ctx, role: str, name: str) -> None:
    """Undo ``_grant_policy``: detach the managed policy or delete the inline one."""
    if name in _MANAGED_POLICY_ARNS:
        iam.detach_role_policy(RoleName=role, PolicyArn=_MANAGED_POLICY_ARNS[name])
    else:
        iam.delete_role_policy(RoleName=role, PolicyName=name)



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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
    """Delete ``name`` until several consecutive reads find it absent; a late flush recreates it."""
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


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", source)
    return buf.getvalue()


def _execution_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-dcbt-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for policy in _DURABLE_POLICIES:
        _grant_policy(iam, ctx, name, policy)
        ctx.on_cleanup(_teardown(
            lambda p=policy: _revoke_policy(iam, ctx, name, p), "NoSuchEntity"))
    return arn


def _durable_function(ctx, lam, logs, role_arn: str) -> str:
    fn = ctx.unique_name("sim2real-dcbt-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(8):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _package(_SOURCE)}, Timeout=60,
                DurableConfig={"ExecutionTimeout": 600, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120}
    )
    return fn


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, at least half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _settle(ctx, lam, arn: str, budget_s: float = 240.0) -> dict:
    """GetDurableExecution once the execution reaches a terminal status."""
    timeout_s = _budget_s(ctx, budget_s, 60)
    deadline = time.monotonic() + timeout_s
    while True:
        desc = lam.get_durable_execution(DurableExecutionArn=arn)
        if desc["Status"] not in ("RUNNING",):
            return desc
        if time.monotonic() > deadline:
            if timeout_s < budget_s:
                raise TimeoutError(
                    f"durable execution still {desc['Status']!r}: "
                    "the run budget ended first; not graded"
                )
            raise AssertionError(f"durable execution still {desc['Status']!r} after {budget_s}s")
        time.sleep(2)


def _history(lam, arn: str) -> list:
    events: list = []
    kwargs = {"DurableExecutionArn": arn, "IncludeExecutionData": True}
    while True:
        page = lam.get_durable_execution_history(**kwargs)
        events.extend(page["Events"])
        if not page.get("NextMarker"):
            return events
        kwargs["Marker"] = page["NextMarker"]


def _callback_started(ctx, lam, arn: str, name: str, budget_s: float = 180.0) -> dict:
    """The CallbackStarted event of the callback named ``name``, once history shows it."""
    timeout_s = _budget_s(ctx, budget_s, 60)
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            events = _history(lam, arn)
        except ClientError as exc:
            # A just-started execution may not be readable yet.
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            events = []
        for ev in events:
            if ev["EventType"] == "CallbackStarted" and ev.get("Name", "").startswith(name):
                return ev
        if time.monotonic() > deadline:
            if timeout_s < budget_s:
                raise TimeoutError(
                    f"no CallbackStarted event for {name!r}: the run budget ended first; not graded"
                )
            raise AssertionError(f"no CallbackStarted event for {name!r} within {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """A callback nobody answers before its timeout is recorded as CallbackTimedOut with ErrorType
    Callback.Timeout and no message, while an answered callback records CallbackSucceeded.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_GetDurableExecutionHistory.html
    Reference: https://docs.aws.amazon.com/durable-execution/sdk-reference/operations/callback/
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    fn = _durable_function(ctx, lam, logs, _execution_role(ctx, iam))
    started = lam.invoke(
        FunctionName=fn, Qualifier="$LATEST", InvocationType="Event", Payload=b"{}",
        DurableExecutionName=ctx.unique_name("sim2real-dcbt-run-"),
    )
    assert started["StatusCode"] == 202, f"durable Invoke answered {started['StatusCode']!r}"
    arn = started["DurableExecutionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.stop_durable_execution(DurableExecutionArn=arn),
                             "ResourceNotFoundException"))

    signature = ctx.unique_name("signed-by-")
    first = _callback_started(ctx, lam, arn, "await-signature")
    lam.send_durable_execution_callback_success(
        CallbackId=first["CallbackStartedDetails"]["CallbackId"],
        Result=json.dumps(signature).encode(),
    )

    desc = _settle(ctx, lam, arn)
    assert desc["Status"] == "SUCCEEDED", (
        f"the handler catches the expired callback, so the execution must succeed; got "
        f"{desc['Status']!r} with error {desc.get('Error')!r}"
    )
    result = json.loads(desc["Result"])
    assert result == {"signed": json.dumps(signature), "receipt": "expired"}, (
        f"the execution result must carry the answered payload and the expiry: {result!r}"
    )

    callbacks: dict = {}
    for ev in _history(lam, arn):
        if ev.get("SubType") == "Callback":
            label = "signature" if ev["Name"].startswith("await-signature") else "receipt"
            callbacks.setdefault(label, []).append(ev)
    assert set(callbacks) == {"signature", "receipt"}, (
        f"history holds callback events for {sorted(callbacks)!r}"
    )

    answered = [ev["EventType"] for ev in callbacks["signature"]]
    assert answered == ["CallbackStarted", "CallbackSucceeded"], (
        f"the answered callback's events were {answered!r}"
    )
    expired = [ev["EventType"] for ev in callbacks["receipt"]]
    assert expired == ["CallbackStarted", "CallbackTimedOut"], (
        f"the unanswered callback's events were {expired!r}"
    )
    opened, closed = callbacks["receipt"]
    assert closed["Id"] == opened["Id"], "CallbackTimedOut does not name the callback it closes"
    assert opened["CallbackStartedDetails"]["Timeout"] == 3, (
        f"CallbackStarted recorded timeout {opened['CallbackStartedDetails'].get('Timeout')!r}"
    )
    error = closed["CallbackTimedOutDetails"]["Error"]
    assert error == {"Payload": {"ErrorType": "Callback.Timeout"}, "Truncated": False}, (
        f"CallbackTimedOutDetails.Error is {error!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
