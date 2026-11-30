"""durable-chained-invoke-of-a-target-past-its-timeout-records-the-timeout."""
from __future__ import annotations

import io
import json
import time
import zipfile
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-chained-invoke-of-a-target-past-its-timeout-records-the-timeout"
GROUP = "durable-execution"
SERVICES = ["lambda"]

_WORKER = '''
import time


def handler(event, context):
    time.sleep(event["hold_s"])
    return {"held": event["hold_s"], "label": event["label"].upper()}
'''

_COORDINATOR = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution


@durable_execution
def handler(event, context: DurableContext):
    reply = context.invoke(event["worker"], event["job"], name="tally")
    return {"outcome": "worker-answered", "reply": reply}
'''

_TERMINAL = ("SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED")


def _package(module: str, source: str) -> bytes:
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(f"{module}.py", source)
    return data.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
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
                raise AssertionError(f"log group still present after {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


def _await(read, finished, seconds: float, label: str):
    limit = time.monotonic() + seconds
    while True:
        try:
            current = read()
        except ClientError as exc:
            # An execution started asynchronously may not be readable yet.
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            current = None
        if current is not None and finished(current):
            return current
        if time.monotonic() > limit:
            raise AssertionError(f"{label}: not reached in {seconds:.0f}s, last {current!r}")
        time.sleep(2)


def _seconds(ctx: Any, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(20.0, min(cap, left - 60.0))


def _stop_if_running(ctx: Any, lam, arn: str) -> None:
    """Stop an execution still running at teardown and wait until it is terminal."""
    if lam.get_durable_execution(DurableExecutionArn=arn)["Status"] in _TERMINAL:
        return
    try:
        lam.stop_durable_execution(DurableExecutionArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "InvalidParameterValueException"):
            raise
    _await(lambda: lam.get_durable_execution(DurableExecutionArn=arn),
           lambda e: e["Status"] in _TERMINAL, _seconds(ctx, 60.0), "stopped execution")


def _start(ctx: Any, lam, coordinator: str, payload: dict) -> str:
    execution = ctx.unique_name("tally-")
    resp = lam.invoke(FunctionName=coordinator, Qualifier="$LATEST", InvocationType="Event",
                      Payload=json.dumps(payload).encode(), DurableExecutionName=execution)
    arn = resp["DurableExecutionArn"]
    ctx.on_cleanup(lambda a=arn: _stop_if_running(ctx, lam, a))
    return arn


def _events(lam, arn: str) -> list:
    events, marker = [], None
    while True:
        kwargs = {"DurableExecutionArn": arn, "IncludeExecutionData": True}
        if marker:
            kwargs["Marker"] = marker
        page = lam.get_durable_execution_history(**kwargs)
        events.extend(page["Events"])
        marker = page.get("NextMarker")
        if not marker:
            return events


# The worker's own function timeout, the limit the slow job outlasts.
_WORKER_TIMEOUT_S = 3


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx: Any) -> None:
    """A durable context.invoke() whose target runs past its own function timeout fails the
    execution and records ChainedInvokeFailed with the Sandbox.Timedout error, never a success;
    a job that finishes inside the timeout returns the target's reply.

    Reference: https://docs.aws.amazon.com/durable-execution/sdk-reference/operations/invoke/
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/configuration-timeout.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    prefix = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function"

    sleeper = ctx.unique_name("sim2real-holdworker-")
    driver = ctx.unique_name("sim2real-holddriver-")
    role = ctx.unique_name("sim2real-holdrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction",
         "Resource": [f"{prefix}:{sleeper}", f"{prefix}:{sleeper}:*"]},
        {"Effect": "Allow",
         "Action": ["lambda:GetDurableExecutionState", "lambda:CheckpointDurableExecution"],
         "Resource": f"{prefix}:{driver}:*"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="hold", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="hold"),
                             "NoSuchEntity"))

    specs = (
        (sleeper, "worker", _WORKER, {"Timeout": _WORKER_TIMEOUT_S}),
        (driver, "coordinator", _COORDINATOR,
         {"Timeout": 60, "DurableConfig": {"ExecutionTimeout": 300, "RetentionPeriodInDays": 1}}),
    )
    for fn, module, source, settings in specs:
        ctx.on_cleanup(lambda f=fn: _reap_log_group(logs, f"/aws/lambda/{f}"))
        for attempt in range(10):
            try:
                lam.create_function(FunctionName=fn, Runtime="python3.13", Role=role_arn,
                                    Handler=f"{module}.handler", Code={"ZipFile": _package(module, source)},
                                    MemorySize=128, Tags={"sim2real": CHECK}, **settings)
                break
            except ClientError as exc:
                # A role created moments ago is not yet assumable by Lambda.
                if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                    raise
                time.sleep(min(2 ** attempt, 10))
        ctx.on_cleanup(_teardown(lambda f=fn: lam.delete_function(FunctionName=f),
                                 "ResourceNotFoundException"))
        _await(lambda f=fn: lam.get_function_configuration(FunctionName=f),
               lambda c: c.get("State") == "Active", _seconds(ctx, 120.0), f"{fn} Active")

    # The quick job goes first, repeated only while the fresh invoke grant is still propagating.
    for attempt in range(6):
        quick_arn = _start(ctx, lam, driver, {"worker": sleeper, "job": {"hold_s": 0, "label": "quiet"}})
        quick = _await(lambda a=quick_arn: lam.get_durable_execution(DurableExecutionArn=a, IncludeExecutionData=True),
                       lambda e: e["Status"] in _TERMINAL, _seconds(ctx, 120.0), "quick execution")
        quick_types = [e["EventType"] for e in _events(lam, quick_arn)]
        if "ChainedInvokeFailed" not in quick_types or attempt == 5:
            break
        time.sleep(min(2 ** attempt, 10))
    assert quick["Status"] == "SUCCEEDED", f"quick execution ended {quick['Status']!r}: {quick.get('Error')!r}"
    assert json.loads(quick["Result"]) == {"outcome": "worker-answered", "reply": {"held": 0, "label": "QUIET"}}, (
        f"the quick execution should return the worker's reply, got {quick.get('Result')!r}")
    assert "ChainedInvokeSucceeded" in quick_types and "ChainedInvokeFailed" not in quick_types, (
        f"the quick job's history should hold ChainedInvokeSucceeded only, got {quick_types!r}")

    hold_s = _WORKER_TIMEOUT_S + 5
    slow_arn = _start(ctx, lam, driver, {"worker": sleeper, "job": {"hold_s": hold_s, "label": "late"}})
    slow = _await(lambda: lam.get_durable_execution(DurableExecutionArn=slow_arn, IncludeExecutionData=True),
                  lambda e: e["Status"] in _TERMINAL, _seconds(ctx, 150.0), "slow execution")
    assert slow["Status"] == "FAILED", (
        f"a chained target past its timeout should fail the execution, got {slow['Status']!r}: "
        f"{slow.get('Result')!r}")

    slow_events = _events(lam, slow_arn)
    slow_types = [e["EventType"] for e in slow_events]
    assert "ChainedInvokeSucceeded" not in slow_types, (
        f"a timed-out worker must not record ChainedInvokeSucceeded, got {slow_types!r}")
    failed = [e for e in slow_events if e["EventType"] == "ChainedInvokeFailed"]
    assert failed, f"expected a ChainedInvokeFailed event, got {slow_types!r}"
    error = failed[0]["ChainedInvokeFailedDetails"]["Error"]["Payload"]
    assert error.get("ErrorType") == "Sandbox.Timedout", (
        f"the timed-out worker should report Sandbox.Timedout, got {error!r}")
    # The message wraps the worker's run-specific request id between a fixed lead and tail.
    message = error.get("ErrorMessage", "")
    tail = f" Error: Task timed out after {_WORKER_TIMEOUT_S}.00 seconds"
    assert message.startswith("RequestId: ") and message.endswith(tail), (
        f"the timeout message should name the worker's {_WORKER_TIMEOUT_S} s limit, got {message!r}")
    started = [e for e in slow_events if e["EventType"] == "ChainedInvokeStarted"]
    assert started and started[0]["ChainedInvokeStartedDetails"]["FunctionName"] == sleeper, (
        f"ChainedInvokeStarted should name the worker, got {[e.get('ChainedInvokeStartedDetails') for e in started]!r}")
    assert failed[0]["Id"] == started[0]["Id"], (
        f"the timeout should close the started operation, ids {failed[0]['Id']!r} vs {started[0]['Id']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
