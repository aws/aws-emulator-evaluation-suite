"""durable-chained-invoke-of-a-raising-target-records-its-error."""
from __future__ import annotations

import io
import json
import time
import zipfile
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-chained-invoke-of-a-raising-target-records-its-error"
GROUP = "durable-execution"
SERVICES = ["lambda"]

_WORKER = '''
class LedgerShortfall(Exception):
    pass


def handler(event, context):
    if event["audit"]:
        raise LedgerShortfall(f"ledger {event['ledger']} is short by {event['missing']} units")
    return {"total": event["a"] + event["b"]}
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


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx: Any) -> None:
    """When a durable context.invoke() target raises, the execution fails and its history records
    ChainedInvokeFailed carrying the target's own error type and message, never ChainedInvokeSucceeded;
    the same chain with a non-raising job succeeds with the target's computed reply.

    Reference: https://docs.aws.amazon.com/durable-execution/sdk-reference/operations/invoke/
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-invoking.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    iam = ctx.client("iam")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]

    worker = ctx.unique_name("sim2real-tallyworker-")
    coordinator = ctx.unique_name("sim2real-tallycoord-")
    base = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function"

    role = ctx.unique_name("sim2real-tallyrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
         "Resource": f"{base}:{coordinator}:*"},
        {"Effect": "Allow", "Action": "lambda:InvokeFunction",
         "Resource": [f"{base}:{worker}", f"{base}:{worker}:*"]},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="tally", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="tally"),
                             "NoSuchEntity"))

    for fn, module, source, extra in (
        (worker, "worker", _WORKER, {}),
        (coordinator, "coordinator", _COORDINATOR,
         {"DurableConfig": {"ExecutionTimeout": 300, "RetentionPeriodInDays": 1}}),
    ):
        ctx.on_cleanup(lambda f=fn: _reap_log_group(logs, f"/aws/lambda/{f}"))
        for attempt in range(10):
            try:
                lam.create_function(FunctionName=fn, Runtime="python3.13", Role=role_arn,
                                    Handler=f"{module}.handler", Code={"ZipFile": _package(module, source)},
                                    MemorySize=256, Timeout=60, Tags={"sim2real": CHECK}, **extra)
                break
            except ClientError as exc:
                # Lambda refuses a newly created role until IAM has propagated it.
                if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                    raise
                time.sleep(min(2 ** attempt, 10))
        ctx.on_cleanup(_teardown(lambda f=fn: lam.delete_function(FunctionName=f),
                                 "ResourceNotFoundException"))
        _await(lambda f=fn: lam.get_function_configuration(FunctionName=f),
               lambda c: c.get("State") == "Active", _seconds(ctx, 120.0), f"{fn} Active")

    # The control runs first and is retried only while the new invoke grant has not propagated.
    good_job = {"audit": False, "a": 19, "b": 23, "ledger": 7, "missing": 3}
    for attempt in range(6):
        control_arn = _start(ctx, lam, coordinator, {"worker": worker, "job": good_job})
        control = _await(lambda a=control_arn: lam.get_durable_execution(DurableExecutionArn=a, IncludeExecutionData=True),
                         lambda e: e["Status"] in _TERMINAL, _seconds(ctx, 120.0), "control execution")
        control_events = _events(lam, control_arn)
        refused = any(e["EventType"] == "ChainedInvokeFailed" for e in control_events)
        if not refused or attempt == 5:
            break
        time.sleep(min(2 ** attempt, 10))
    assert control["Status"] == "SUCCEEDED", f"control execution ended {control['Status']!r}: {control.get('Error')!r}"
    assert json.loads(control["Result"]) == {"outcome": "worker-answered", "reply": {"total": 42}}, (
        f"the control should fold the worker's computed total into its result, got {control.get('Result')!r}")
    control_types = [e["EventType"] for e in control_events]
    assert "ChainedInvokeSucceeded" in control_types and "ChainedInvokeFailed" not in control_types, (
        f"the control's history should hold ChainedInvokeSucceeded only, got {control_types!r}")

    bad_job = {"audit": True, "a": 19, "b": 23, "ledger": 7, "missing": 3}
    raised_arn = _start(ctx, lam, coordinator, {"worker": worker, "job": bad_job})
    raised = _await(lambda: lam.get_durable_execution(DurableExecutionArn=raised_arn, IncludeExecutionData=True),
                    lambda e: e["Status"] in _TERMINAL, _seconds(ctx, 120.0), "raising execution")
    assert raised["Status"] == "FAILED", (
        f"an uncaught chained-invoke error should fail the execution, got {raised['Status']!r}: "
        f"{raised.get('Result')!r}")
    assert "Result" not in raised, f"a failed execution should carry no Result, got {raised['Result']!r}"

    raised_events = _events(lam, raised_arn)
    raised_types = [e["EventType"] for e in raised_events]
    assert "ChainedInvokeSucceeded" not in raised_types, (
        f"a raising worker must not record ChainedInvokeSucceeded, got {raised_types!r}")
    failures = [e for e in raised_events if e["EventType"] == "ChainedInvokeFailed"]
    assert failures, f"expected a ChainedInvokeFailed event, got {raised_types!r}"
    payload = failures[0]["ChainedInvokeFailedDetails"]["Error"]["Payload"]
    assert (payload.get("ErrorType"), payload.get("ErrorMessage")) == (
        "LedgerShortfall", "ledger 7 is short by 3 units"), (
        f"ChainedInvokeFailed should carry the worker's own exception, got {payload!r}")
    started = [e for e in raised_events if e["EventType"] == "ChainedInvokeStarted"]
    assert started and started[0]["ChainedInvokeStartedDetails"]["FunctionName"] == worker, (
        f"ChainedInvokeStarted should name the worker, got {[e.get('ChainedInvokeStartedDetails') for e in started]!r}")
    assert failures[0]["Id"] == started[0]["Id"], (
        f"the failure should close the started operation, ids {failures[0]['Id']!r} vs {started[0]['Id']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
