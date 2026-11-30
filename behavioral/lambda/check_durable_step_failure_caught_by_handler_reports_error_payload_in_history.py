"""durable-step-failure-caught-by-handler-reports-error-payload-in-history."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-step-failure-caught-by-handler-reports-error-payload-in-history"
GROUP = "state-machine"
SERVICES = ["lambda"]

_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step
from aws_durable_execution_sdk_python.config import StepConfig
from aws_durable_execution_sdk_python.retries import RetryStrategyConfig, create_retry_strategy

_ONCE = StepConfig(retry_strategy=create_retry_strategy(RetryStrategyConfig(max_attempts=1)))


class LedgerRejected(Exception):
    pass


@durable_step
def reserve(step_context, order):
    raise LedgerRejected(f"order {order} has no stock")


@durable_step
def compensate(step_context, order):
    return {"released": order}


@durable_execution
def main(event, context: DurableContext):
    order = event["order"]
    try:
        context.step(reserve(order), name="reserve", config=_ONCE)
        caught = None
    except Exception as exc:
        caught = str(exc)
    undo = context.step(compensate(order), name="compensate")
    return {"caught": caught, "undo": undo}
'''


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("flow.py", _SOURCE)
    return buf.getvalue()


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
                    budget_s: float = 120.0) -> None:
    """Delete ``name`` until ``reads`` consecutive reads find it absent; raise if it keeps returning."""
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
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(interval_s)


def _wait_s(ctx, cap_s: float) -> float:
    return max(10.0, min(cap_s, _time_left(ctx) - 60.0))


def _execution_role(ctx, fn_name: str) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-durfail-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
         "Resource": [fn_arn, f"{fn_arn}:*"]},
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                       "logs:PutLogEvents"],
         "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn_name}:*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="durable-steps", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="durable-steps"), "NoSuchEntity"))
    return arn


def _create_function(ctx, lam, fn: str, role_arn: str) -> None:
    # A new role can take a few seconds before Lambda may assume it.
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="flow.main",
                Code={"ZipFile": _zip()}, MemorySize=256, Timeout=60,
                DurableConfig={"ExecutionTimeout": 600, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("the execution role was never assumable by Lambda")


def _poll(read, done, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _describe(lam, arn: str) -> dict:
    # A just-started execution can take a moment to become readable.
    try:
        return lam.get_durable_execution(DurableExecutionArn=arn, IncludeExecutionData=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return {"Status": None}


def _history(lam, arn: str) -> list:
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


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A durable step that raises with no retries left is recorded as StepFailed carrying the
    exception's type and message, while a handler that catches it still completes the execution.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-execution-sdk-retries.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-durfail-")
    order = ctx.unique_name("ord-")
    role_arn = _execution_role(ctx, fn)

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_function(ctx, lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 90})

    started = lam.invoke(FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
                         Payload=json.dumps({"order": order}).encode(),
                         DurableExecutionName=ctx.unique_name("run-"))
    assert started["StatusCode"] == 202, f"durable start returned {started['StatusCode']!r}"
    arn = started["DurableExecutionArn"]

    final = _poll(lambda: _describe(lam, arn),
                  lambda e: e["Status"] not in (None, "RUNNING"), _wait_s(ctx, 240.0),
                  "a terminal execution status")
    assert final["Status"] == "SUCCEEDED", (
        f"the handler caught the step failure, so the execution should succeed; got "
        f"{final['Status']!r} with error {final.get('Error')!r}")
    result = json.loads(final["Result"])
    assert result == {"caught": f"order {order} has no stock", "undo": {"released": order}}, (
        f"execution result {result!r} does not carry the caught message and the compensation")

    events = _history(lam, arn)
    reserve = [e for e in events if e.get("Name") == "reserve"]
    kinds = [e["EventType"] for e in reserve]
    assert kinds == ["StepStarted", "StepFailed"], (
        f"the single-attempt step should start once and fail once; history shows {kinds!r}")
    failed = reserve[1]["StepFailedDetails"]
    payload = failed["Error"]["Payload"]
    assert (payload["ErrorType"], payload["ErrorMessage"]) == (
        "LedgerRejected", f"order {order} has no stock"), (
        f"StepFailedDetails.Error.Payload reports {payload.get('ErrorType')!r} / "
        f"{payload.get('ErrorMessage')!r}")
    assert failed["RetryDetails"]["CurrentAttempt"] == 1, (
        f"the only attempt should be reported as attempt 1, got {failed['RetryDetails']!r}")
    assert "NextAttemptDelaySeconds" not in failed["RetryDetails"], (
        f"a step with no attempts left must not schedule another: {failed['RetryDetails']!r}")

    undo = [e["EventType"] for e in events if e.get("Name") == "compensate"]
    assert undo == ["StepStarted", "StepSucceeded"], (
        f"the step after the caught failure should run and succeed; history shows {undo!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
