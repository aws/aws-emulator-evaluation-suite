"""durable-checkpoint-heartbeat-timeout-above-max-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-checkpoint-heartbeat-timeout-above-max-rejected"
GROUP = "durable-execution"
SERVICES = ["lambda"]

_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration


@durable_execution
def handler(event, context: DurableContext):
    context.wait(Duration.from_seconds(event["pause"]))
    return {"resumed": True}
'''

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

_POLICIES = (
    "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
    "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicDurableExecutionRolePolicy",
)

# Well-formed base64 the service never issued for this execution.
_FOREIGN_TOKEN = "c2ltMnJlYWwtbm90LWlzc3VlZA=="
_HEARTBEAT_MAX = 99999999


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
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


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("pauser.py", _SOURCE)
    return buf.getvalue()


def _durable_function(ctx, lam, iam, logs) -> str:
    role = ctx.unique_name("sim2real-hbmax-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    for policy in _POLICIES:
        iam.attach_role_policy(RoleName=role, PolicyArn=policy)
        ctx.on_cleanup(_teardown(
            lambda p=policy: iam.detach_role_policy(RoleName=role, PolicyArn=p), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-hbmax-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(8):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="pauser.handler", Code={"ZipFile": _package()}, Timeout=30,
                DurableConfig={"ExecutionTimeout": 300, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or "role" not in msg:
                raise
            if attempt == 7:
                raise
            # a just-created role can take a few seconds before Lambda may assume it
            time.sleep(2 ** min(attempt, 3))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 120})
    return name


def _until(observe, what: str, budget_s: float = 180.0):
    deadline = time.monotonic() + budget_s
    while True:
        result = observe()
        if result:
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s}s")
        time.sleep(3)


def _arn_by_name(lam, name: str, execution: str):
    page = lam.list_durable_executions_by_function(FunctionName=name, DurableExecutionName=execution)
    found = [e["DurableExecutionArn"] for e in page["DurableExecutions"]]
    return found[0] if found else None


def _waiting(lam, arn: str) -> bool:
    """True once the execution has checkpointed its WAIT and is suspended in RUNNING."""
    try:
        status = lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return False
        raise
    if status != "RUNNING":
        raise AssertionError(f"execution left RUNNING before the probes: {status!r}")
    events = lam.get_durable_execution_history(DurableExecutionArn=arn)["Events"]
    return any(e.get("EventType") == "WaitStarted" for e in events)


def _callback_start(seconds: int) -> list[dict]:
    return [{
        "Id": "sim2real-callback",
        "Type": "CALLBACK",
        "Action": "START",
        "CallbackOptions": {"TimeoutSeconds": 60, "HeartbeatTimeoutSeconds": seconds},
    }]


def _history(lam, arn: str) -> list[dict]:
    events: list[dict] = []
    marker = None
    while True:
        kwargs = {"DurableExecutionArn": arn}
        if marker:
            kwargs["Marker"] = marker
        page = lam.get_durable_execution_history(**kwargs)
        events.extend(page["Events"])
        marker = page.get("NextMarker")
        if not marker:
            return events


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A checkpoint's callback heartbeat timeout is capped at 99999999 seconds: one second more is
    refused by validation, the cap itself reaches the token check, and the execution runs on.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    name = _durable_function(ctx, lam, iam, logs)

    execution = ctx.unique_name("sim2real-hbmax-run-")
    sent = lam.invoke(
        FunctionName=name, Qualifier="$LATEST", InvocationType="Event",
        Payload=json.dumps({"pause": 45}).encode(), DurableExecutionName=execution,
    )
    assert sent["StatusCode"] == 202, f"asynchronous invoke answered {sent['StatusCode']!r}"
    arn = _until(lambda: _arn_by_name(lam, name, execution), "the execution being listed")
    _until(lambda: _waiting(lam, arn), "the execution suspending on its wait")

    over = _refusal(lambda: lam.checkpoint_durable_execution(
        DurableExecutionArn=arn, CheckpointToken=_FOREIGN_TOKEN,
        Updates=_callback_start(_HEARTBEAT_MAX + 1)))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{_HEARTBEAT_MAX + 1}' at "
        "'updates.1.member.callbackOptions.heartbeatTimeoutSeconds' failed to satisfy constraint: "
        f"Member must have value less than or equal to {_HEARTBEAT_MAX}",
    )
    assert over == want, f"heartbeat {_HEARTBEAT_MAX + 1} answered {over!r}, expected {want!r}"

    at_cap = _refusal(lambda: lam.checkpoint_durable_execution(
        DurableExecutionArn=arn, CheckpointToken=_FOREIGN_TOKEN,
        Updates=_callback_start(_HEARTBEAT_MAX)))
    token_refusal = ("InvalidParameterValueException", "Invalid checkpoint token")
    assert at_cap == token_refusal, (
        f"heartbeat {_HEARTBEAT_MAX} answered {at_cap!r}, expected the token refusal {token_refusal!r}"
    )

    final = _until(
        lambda: (lambda s: s if s != "RUNNING" else None)(
            lam.get_durable_execution(DurableExecutionArn=arn)["Status"]),
        "the execution finishing",
    )
    assert final == "SUCCEEDED", f"the execution ended {final!r} after the refused checkpoints"

    # the finished execution's history is complete, so absence here is final
    history = _history(lam, arn)
    kinds = sorted({e.get("EventType", "") for e in history})
    assert not any(k.startswith("Callback") for k in kinds), (
        f"a callback operation was recorded from a refused checkpoint; event types {kinds!r}"
    )
    assert "sim2real-callback" not in json.dumps(history, default=str), (
        "the refused update's operation id appears in the execution history"
    )
    assert "WaitSucceeded" in kinds, f"the wait never completed; event types {kinds!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
