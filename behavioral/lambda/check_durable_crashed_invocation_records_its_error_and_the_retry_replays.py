"""durable-crashed-invocation-records-its-error-and-the-retry-replays."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-crashed-invocation-records-its-error-and-the-retry-replays"
GROUP = "state-machine"
SERVICES = ["lambda"]

# The step body runs only when the step has no stored result. The process exits right after it,
# so the first invocation crashes; the retry replays the stored step and returns normally.
_SOURCE = '''
import os

from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step

_RAN_HERE = []


@durable_step
def allocate(step_context, sku):
    _RAN_HERE.append(sku)
    return "bin-7:" + sku


@durable_execution
def handler(event, context: DurableContext):
    slot = context.step(allocate(event["sku"]))
    if _RAN_HERE:
        os._exit(3)
    return {"slot": slot, "sku": event["sku"]}
'''

_ASSUME_PENDING = "The role defined for the function cannot be assumed by Lambda."
_ENDED = {"SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED"}
# Retries after a failed invocation back off; the end of the run is awaited this long at most.
_RUN_END_WAIT_S = 420
# A durable function can keep reading for a while after its delete is accepted.
_GONE_WAIT_S = 180


def _ignore_missing(undo, *codes: str):
    """A cleanup that treats only ``codes`` as already gone and raises on anything else."""

    def cleanup() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return cleanup


def _purge_log_group(logs, group: str, budget_s: float = 40.0) -> None:
    """Delete ``group`` until three reads in a row find it gone; a late log flush recreates it."""
    stop_at = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > stop_at:
                raise AssertionError(f"log group {group!r} kept reappearing for {budget_s}s")
            time.sleep(2)


def _wait_for(ctx, probe, cap_s: float, label: str):
    """Call ``probe`` until it returns something truthy, within the runner's remaining time."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(10.0, min(cap_s, left - 90.0))
    stop_at = time.monotonic() + cap
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > stop_at:
            raise AssertionError(f"gave up after {cap:.0f}s waiting for {label}")
        time.sleep(2)


def _role(ctx, function_name: str) -> str:
    """An execution role allowed to checkpoint this function and write its own log group."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-crashrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "lambda.amazonaws.com"}}]}
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    function_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{function_name}"
    permissions = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": [function_arn, function_arn + ":*"],
         "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"]},
        {"Effect": "Allow",
         "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{function_name}:*",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="durable-run",
                        PolicyDocument=json.dumps(permissions))
    ctx.on_cleanup(_ignore_missing(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="durable-run"), "NoSuchEntity"))
    return arn


def _remove_function(lam, function_name: str) -> None:
    """Delete the function and read until it is gone, so the role is removed only after it."""
    lam.delete_function(FunctionName=function_name)
    stop_at = time.monotonic() + _GONE_WAIT_S
    while True:
        try:
            lam.get_function_configuration(FunctionName=function_name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop_at:
            raise AssertionError(f"function {function_name!r} still readable {_GONE_WAIT_S}s after delete")
        time.sleep(2)


def _deploy(ctx, lam, function_name: str, role_arn: str) -> None:
    package = io.BytesIO()
    with zipfile.ZipFile(package, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("allocator.py", _SOURCE)
    ctx.on_cleanup(lambda: _purge_log_group(ctx.client("logs"), f"/aws/lambda/{function_name}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=function_name, Runtime="python3.13", Role=role_arn,
                Handler="allocator.handler", Code={"ZipFile": package.getvalue()},
                Timeout=20, MemorySize=256,
                DurableConfig={"ExecutionTimeout": 300, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # IAM makes a new role assumable by Lambda only after it propagates.
            if exc.response["Error"]["Message"] != _ASSUME_PENDING or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_ignore_missing(lambda: _remove_function(lam, function_name),
                                   "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=function_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _stop_unless_ended(lam, execution_arn: str) -> None:
    try:
        status = lam.get_durable_execution(DurableExecutionArn=execution_arn)["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if status not in _ENDED:
        lam.stop_durable_execution(DurableExecutionArn=execution_arn)


def _history(lam, execution_arn: str) -> list:
    events, marker = [], None
    while True:
        request = {"DurableExecutionArn": execution_arn, "IncludeExecutionData": True}
        if marker:
            request["Marker"] = marker
        page = lam.get_durable_execution_history(**request)
        events.extend(page["Events"])
        marker = page.get("NextMarker")
        if not marker:
            return events


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An invocation whose process exits is recorded in history with its error, and the retry
    replays the stored step instead of rerunning it, so the execution still succeeds.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-execution-sdk-retries.html
    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_GetDurableExecutionHistory.html
    """
    lam = ctx.client("lambda")
    function_name = ctx.unique_name("sim2real-crash-")
    _deploy(ctx, lam, function_name, _role(ctx, function_name))

    sku = "SKU-4417"
    started = lam.invoke(
        FunctionName=function_name, Qualifier="$LATEST", InvocationType="Event",
        DurableExecutionName=ctx.unique_name("alloc-"), Payload=json.dumps({"sku": sku}).encode(),
    )
    assert started["StatusCode"] == 202, f"durable async invoke answered {started['StatusCode']!r}"
    execution_arn = started["DurableExecutionArn"]
    ctx.on_cleanup(lambda: _stop_unless_ended(lam, execution_arn))

    def ended():
        try:
            status = lam.get_durable_execution(DurableExecutionArn=execution_arn)["Status"]
        except ClientError as exc:
            # A just-started execution can take a moment to become readable.
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return None
            raise
        return status if status in _ENDED else None

    status = _wait_for(ctx, ended, _RUN_END_WAIT_S, "the execution to end")
    events = _history(lam, execution_arn)
    kinds = [e["EventType"] for e in events]
    assert status == "SUCCEEDED", f"execution ended {status!r}; history {kinds!r}"

    completed = [e for e in events if e["EventType"] == "InvocationCompleted"]
    crashed = [e for e in completed if "Error" in e["InvocationCompletedDetails"]]
    clean = [e for e in completed if "Error" not in e["InvocationCompletedDetails"]]
    assert len(crashed) == 1 and len(clean) == 1, (
        f"expected one crashed and one clean invocation, got {[e['InvocationCompletedDetails'] for e in completed]!r}"
    )
    first = crashed[0]["InvocationCompletedDetails"]
    payload = first["Error"].get("Payload", {})
    assert payload.get("ErrorType") == "Runtime.ExitError", (
        f"crashed invocation's Error.Payload was {first['Error']!r}"
    )
    assert payload.get("ErrorMessage") == (
        f"RequestId: {first['RequestId']} Error: Runtime exited with error: exit status 3"
    ), f"crashed invocation's error message was {payload.get('ErrorMessage')!r}"

    steps = [e for e in events if e["EventType"] == "StepSucceeded"]
    assert len(steps) == 1, f"the step should succeed once and then replay, history {kinds!r}"
    result = json.loads(lam.get_durable_execution(DurableExecutionArn=execution_arn)["Result"])
    assert result == {"slot": f"bin-7:{sku}", "sku": sku}, f"execution result was {result!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
