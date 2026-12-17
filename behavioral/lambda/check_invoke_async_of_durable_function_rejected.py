"""invoke-async-of-durable-function-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-async-of-durable-function-rejected"
GROUP = "invocation-modes"
SERVICES = ["lambda"]

_DURABLE_TALLY = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution


@durable_execution
def handler(event, context: DurableContext):
    total = context.step(lambda _: sum(event.get("parts", [])), name="tally")
    return {"total": total}
'''

_PLAIN_TALLY = '''
import json


def handler(event, context):
    total = sum(event.get("parts", []))
    print(json.dumps({"tallied": total}))
    return {"total": total}
'''

_PARTS = [4, 5, 6]

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 5, interval_s: float = 2.0,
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


def _refusal(call) -> tuple:
    """The (code, message) ``call`` is refused with; an unexpected success raises."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call answered {result!r}")


def _zip(module: str, source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{module}.py", source)
    return buf.getvalue()


def _execution_role(ctx, iam) -> str:
    """A Lambda role allowed to checkpoint durable executions and write its own logs."""
    name = ctx.unique_name("sim2real-iadur-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_TRUST,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="tally-run", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
            "lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState",
            "logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]}],
    }))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="tally-run"),
                             "NoSuchEntity"))
    return arn


def _function(ctx, lam, logs, role_arn: str, prefix: str, source: str, **extra) -> str:
    name = ctx.unique_name(prefix)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="tally.handler",
                Code={"ZipFile": _zip("tally", source)}, Timeout=30, MemorySize=256,
                Tags={"sim2real": CHECK}, **extra)
            break
        except ClientError as exc:
            # A new role is assumable by Lambda only after IAM propagates it; no read reports that.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name


def _executions(lam, fn: str) -> list:
    """Every durable execution of ``fn``'s $LATEST, following NextMarker."""
    found, marker = [], None
    while True:
        kwargs = {"FunctionName": fn, "Qualifier": "$LATEST", "MaxItems": 50}
        if marker:
            kwargs["Marker"] = marker
        page = lam.list_durable_executions_by_function(**kwargs)
        found.extend(page.get("DurableExecutions", []))
        marker = page.get("NextMarker")
        if not marker:
            return found


def _listed_with(lam, fn: str, name: str, budget_s: float = 60.0) -> list:
    """The sorted execution names of ``fn`` once ``name`` is among them."""
    deadline = time.monotonic() + budget_s
    while True:
        names = sorted(e["DurableExecutionName"] for e in _executions(lam, fn))
        if name in names:
            return names
        if time.monotonic() > deadline:
            raise AssertionError(f"execution {name!r} not listed after {budget_s}s: {names!r}")
        time.sleep(2)


def _tallies(logs, group: str, budget_s: float = 180.0) -> list:
    """The ``tallied`` values the plain function has logged, once there is at least one."""
    deadline = time.monotonic() + budget_s
    while True:
        found = []
        try:
            for page in logs.get_paginator("filter_log_events").paginate(
                    logGroupName=group, filterPattern='"tallied"'):
                found.extend(json.loads(e["message"])["tallied"] for e in page["events"]
                             if e["message"].lstrip().startswith("{"))
        except ClientError as exc:
            # The log group appears with the function's first run.
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if found:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"the queued plain-function event logged nothing in {budget_s}s")
        time.sleep(2)


def _stop_if_running(lam, arn: str) -> None:
    if lam.get_durable_execution(DurableExecutionArn=arn)["Status"] == "RUNNING":
        lam.stop_durable_execution(DurableExecutionArn=arn)


def _settled(lam, arn: str, budget_s: float = 150.0) -> dict:
    """GetDurableExecution once the execution is readable and has left RUNNING."""
    deadline = time.monotonic() + budget_s
    status = "not yet readable"
    while True:
        try:
            got = lam.get_durable_execution(DurableExecutionArn=arn)
            status = got["Status"]
            if status != "RUNNING":
                return got
        except ClientError as exc:
            # A just-started execution's record becomes readable shortly after Invoke returns.
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"execution not settled after {budget_s}s; last {status!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """InvokeAsync on a durable function is refused and starts no execution, while Invoke with
    InvocationType Event runs it and InvokeAsync still queues a plain function.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_InvokeAsync.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-invoking.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    args = json.dumps({"parts": _PARTS}).encode()

    role_arn = _execution_role(ctx, iam)
    durable = _function(ctx, lam, logs, role_arn, "sim2real-iadur-fn-", _DURABLE_TALLY,
                        DurableConfig={"ExecutionTimeout": 600, "RetentionPeriodInDays": 1})
    plain = _function(ctx, lam, logs, role_arn, "sim2real-iaplain-fn-", _PLAIN_TALLY)

    # The same InvokeAsync request is served for a function without durable execution.
    queued = lam.invoke_async(FunctionName=plain, InvokeArgs=args)
    assert queued["Status"] == 202, f"InvokeAsync of the plain function answered {queued['Status']!r}"

    expected = ("InvalidRequestContentException",
                "You cannot invoke a durable function using InvokeAsync.")
    got = _refusal(lambda: lam.invoke_async(FunctionName=durable, InvokeArgs=args))
    assert got == expected, f"InvokeAsync of the durable function answered {got!r}"
    got_latest = _refusal(lambda: lam.invoke_async(FunctionName=f"{durable}:$LATEST",
                                                   InvokeArgs=args))
    assert got_latest == expected, f"InvokeAsync of the durable $LATEST answered {got_latest!r}"

    # The documented asynchronous path starts the execution InvokeAsync was refused.
    run_name = ctx.unique_name("tally-")
    started = lam.invoke(FunctionName=durable, Qualifier="$LATEST", InvocationType="Event",
                         Payload=args, DurableExecutionName=run_name)
    assert started["StatusCode"] == 202, f"Invoke Event answered {started['StatusCode']!r}"
    arn = started["DurableExecutionArn"]
    ctx.on_cleanup(_teardown(lambda: _stop_if_running(lam, arn), "ResourceNotFoundException"))
    final = _settled(lam, arn)
    assert final["Status"] == "SUCCEEDED", f"the Event-invoked execution ended {final['Status']!r}"
    assert json.loads(final["Result"]) == {"total": sum(_PARTS)}, (
        f"execution Result was {final['Result']!r}, expected total {sum(_PARTS)}"
    )

    names = _listed_with(lam, durable, run_name)
    assert names == [run_name], (
        f"the durable function should hold only the Event-invoked execution, listed {names!r}"
    )

    ran = _tallies(logs, f"/aws/lambda/{plain}")
    # Asynchronous delivery is at least once, so only the logged values are graded.
    assert set(ran) == {sum(_PARTS)}, f"the InvokeAsync event of the plain function logged {ran!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
