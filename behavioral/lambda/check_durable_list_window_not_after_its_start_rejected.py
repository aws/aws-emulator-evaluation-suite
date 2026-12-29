"""durable-list-window-not-after-its-start-rejected."""
from __future__ import annotations

import datetime
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-list-window-not-after-its-start-rejected"
GROUP = "durable-execution"
SERVICES = ["lambda"]

# A durable handler with no operations: each execution ends SUCCEEDED on its first invocation.
_HANDLER = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution


@durable_execution
def handler(event, context: DurableContext):
    return {"label": event["label"]}
'''
_ENDED = ("SUCCEEDED", "FAILED", "STOPPED", "TIMED_OUT")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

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


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("bounds.py", _HANDLER)
    return buf.getvalue()


def _execution_role(ctx, name: str) -> str:
    """A role Lambda assumes, allowed to log into its own group and to checkpoint."""
    iam = ctx.client("iam")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Resource": "*",
        "Action": ["logs:CreateLogStream", "logs:PutLogEvents",
                   "lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"]}]}
    iam.put_role_policy(RoleName=name, PolicyName="bounds", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="bounds"), "NoSuchEntity"))
    # fixed-wait: IAM reports no propagation; the create below also retries an unassumable role.
    time.sleep(8)
    return arn


def _create_durable_function(ctx, lam, name: str, role: str) -> None:
    """Create the durable function, retrying only while its new role cannot yet be assumed."""
    backoff = 2.0
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="bounds.handler", Role=role,
                Code={"ZipFile": _package()}, Timeout=15, MemorySize=128,
                DurableConfig={"ExecutionTimeout": 120, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            error = exc.response["Error"]
            if (error["Code"] != "InvalidParameterValueException"
                    or "cannot be assumed" not in error.get("Message", "") or attempt == 9):
                raise
            time.sleep(backoff)
            backoff = min(backoff * 2, 16.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _stop_unless_ended(lam, arn: str) -> None:
    try:
        status = lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if status not in _ENDED:
        lam.stop_durable_execution(DurableExecutionArn=arn)


def _run_to_success(ctx, lam, fn: str, execution: str) -> dict:
    """Start one execution, then read it once it has SUCCEEDED."""
    started = lam.invoke(FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
                         DurableExecutionName=execution,
                         Payload=json.dumps({"label": execution}).encode())
    arn = started["DurableExecutionArn"]
    ctx.on_cleanup(lambda a=arn: _stop_unless_ended(lam, a))
    assert started["StatusCode"] == 202, (
        f"the asynchronous start of {execution!r} answered {started['StatusCode']!r}"
    )
    deadline = time.monotonic() + 120
    while True:
        try:
            got = lam.get_durable_execution(DurableExecutionArn=arn)
        except ClientError as exc:
            # An asynchronous start becomes readable shortly after its 202.
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            got = {"Status": "NOT_YET_READABLE"}
        if got["Status"] == "SUCCEEDED":
            return got
        assert got["Status"] not in _ENDED, (
            f"execution {execution!r} ended {got['Status']!r}: {got.get('Error')!r}"
        )
        assert time.monotonic() < deadline, (
            f"execution {execution!r} still {got['Status']!r} after 120s"
        )
        time.sleep(2)


def _refusal(call) -> tuple:
    """(code, HTTP status, message) of the refusal ``call`` raises; an answer raises instead."""
    try:
        answered = call()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"].get("Message", ""))
    raise AssertionError(f"expected the listing to be refused, but it answered {answered!r}")


def _names_once_listed(lam, fn: str, expected: str, budget_s: float, **window) -> list:
    """The names a windowed listing returns once it includes ``expected``; raise if it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        names = [item["DurableExecutionName"] for item in lam.list_durable_executions_by_function(
            FunctionName=fn, **window)["DurableExecutions"]]
        if expected in names:
            return names
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the window {sorted(window)!r} around the execution's start kept listing {names!r}"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A durable-execution listing whose StartedBefore is not later than its StartedAfter is
    refused, whether the window is inverted or empty, while a window one second wide lists the
    execution that started inside it.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_ListDurableExecutionsByFunction.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-behav-dbnd-")
    role = _execution_role(ctx, fn)
    group = f"/aws/lambda/{fn}"
    # The role cannot create log groups, so owning this one keeps a late flush from reviving it.
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    _create_durable_function(ctx, lam, fn, role)
    execution = "bounded-run"
    started_at = _run_to_success(ctx, lam, fn, execution)["StartTimestamp"]
    hour = datetime.timedelta(hours=1)
    left = ctx.time_left()
    budget = 60.0 if left is None else max(5.0, min(60.0, left - 60.0))

    control = _names_once_listed(lam, fn, execution, budget,
                                 StartedAfter=started_at - hour, StartedBefore=started_at + hour)
    assert control == [execution], (
        f"the hour-wide window around the only execution's start listed {control!r}"
    )

    expected = ("InvalidParameterValueException", 400,
                "StartedBefore must be greater than StartedAfter")
    inverted = _refusal(lambda: lam.list_durable_executions_by_function(
        FunctionName=fn, StartedAfter=started_at + hour, StartedBefore=started_at - hour))
    assert inverted == expected, f"an inverted window: expected {expected!r}, got {inverted!r}"
    instant = started_at.replace(microsecond=0)
    empty = _refusal(lambda: lam.list_durable_executions_by_function(
        FunctionName=fn, StartedAfter=instant, StartedBefore=instant))
    assert empty == expected, f"an empty window: expected {expected!r}, got {empty!r}"

    one_second = _names_once_listed(lam, fn, execution, budget, StartedAfter=instant,
                                    StartedBefore=instant + datetime.timedelta(seconds=1))
    assert one_second == [execution], (
        f"the one-second window holding the only execution's start listed {one_second!r}"
    )
    after = _names_once_listed(lam, fn, execution, budget,
                               StartedAfter=started_at - hour, StartedBefore=started_at + hour)
    assert after == [execution], (
        f"after the refusals the hour-wide window listed {after!r}, not only {execution!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
