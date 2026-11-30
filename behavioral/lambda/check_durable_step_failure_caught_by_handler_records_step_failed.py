"""durable-step-failure-caught-by-handler-records-step-failed."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-step-failure-caught-by-handler-records-step-failed"
GROUP = "state-machine"
SERVICES = ["lambda"]

_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step
from aws_durable_execution_sdk_python.config import StepConfig
from aws_durable_execution_sdk_python.retries import RetryStrategyConfig, create_retry_strategy

_SINGLE_ATTEMPT = StepConfig(retry_strategy=create_retry_strategy(RetryStrategyConfig(max_attempts=1)))


class OutOfStock(Exception):
    pass


@durable_step
def reserve_stock(step_context, sku):
    raise OutOfStock(f"sku {sku} has no stock")


@durable_step
def place_backorder(step_context, sku):
    return {"backordered": sku}


@durable_execution
def lambda_handler(event, context: DurableContext):
    sku = event["sku"]
    try:
        context.step(reserve_stock(sku), config=_SINGLE_ATTEMPT)
    except Exception:  # a single-attempt step raises once, and nothing inside can suspend
        return {"path": "backorder", "fallback": context.step(place_backorder(sku))}
    return {"path": "reserved"}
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
    role = ctx.unique_name("sim2real-dstep-role-")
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


def _status(lam, arn: str) -> str:
    try:
        return lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "NOT_VISIBLE_YET"
        raise


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A step that fails on its only attempt is recorded as StepFailed with its error, and a
    handler that catches it runs its fallback step, so the execution still succeeds.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-execution-sdk-retries.html
    """
    lam = ctx.client("lambda")
    fn_name = ctx.unique_name("sim2real-dstep-")
    role_arn = _make_role(ctx, fn_name)
    _make_function(ctx, fn_name, role_arn)

    sku = ctx.unique_name("sku-")
    resp = lam.invoke(
        FunctionName=fn_name, Qualifier="$LATEST", InvocationType="Event",
        DurableExecutionName=ctx.unique_name("stock-"),
        Payload=json.dumps({"sku": sku}).encode(),
    )
    assert resp["StatusCode"] == 202, f"asynchronous durable invoke answered {resp['StatusCode']!r}"
    arn = resp["DurableExecutionArn"]

    final = _poll(ctx, lambda: _status(lam, arn),
                  lambda s: s in ("SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED"), 180,
                  "the execution reaching a terminal status")
    detail = lam.get_durable_execution(DurableExecutionArn=arn, IncludeExecutionData=True)
    assert final == "SUCCEEDED", f"execution ended {final!r}: {detail.get('Error')!r}"
    result = json.loads(detail["Result"])
    assert result == {"path": "backorder", "fallback": {"backordered": sku}}, (
        f"execution result {result!r}; expected the caught failure to lead to the backorder step"
    )

    events = _history(lam, arn)
    kinds = [(e["EventType"], e.get("Name")) for e in events]
    failed = [e for e in events if e["EventType"] == "StepFailed"]
    assert [e.get("Name") for e in failed] == ["reserve_stock"], (
        f"expected one StepFailed, for reserve_stock; history {kinds!r}"
    )
    details = failed[0]["StepFailedDetails"]
    err = details["Error"]["Payload"]
    assert err.get("ErrorType") == "OutOfStock", (
        f"StepFailed carried type {err.get('ErrorType')!r}, not the step's own exception class"
    )
    assert err.get("ErrorMessage") == f"sku {sku} has no stock", (
        f"StepFailed carried message {err.get('ErrorMessage')!r}, not the step's own exception text"
    )
    assert details["RetryDetails"].get("CurrentAttempt") == 1, (
        f"a single-attempt step failed with retry details {details['RetryDetails']!r}"
    )
    failed_id = failed[0]["Id"]
    outcomes = [e["EventType"] for e in events
                if e.get("Id") == failed_id and e["EventType"] != "StepStarted"]
    assert outcomes == ["StepFailed"], f"reserve_stock's outcomes were {outcomes!r}, expected one failure"

    fallback = [e for e in events if e["EventType"] == "StepSucceeded" and e.get("Name") == "place_backorder"]
    assert len(fallback) == 1, f"expected the fallback step to succeed once; history {kinds!r}"
    assert not any(k == "ExecutionFailed" for k, _ in kinds), f"a caught step failure failed the run: {kinds!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
