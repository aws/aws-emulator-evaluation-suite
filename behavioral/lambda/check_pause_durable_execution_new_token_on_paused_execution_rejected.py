"""pause-durable-execution-new-token-on-paused-execution-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pause-durable-execution-new-token-on-paused-execution-rejected"
GROUP = "durable-pause"
SERVICES = ["lambda"]

_HANDLER = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration, WaitForCallbackConfig


def _publish(callback_id, step_context):
    return None


@durable_execution
def lambda_handler(event, context: DurableContext):
    reply = context.wait_for_callback(
        _publish,
        name="gate",
        config=WaitForCallbackConfig(timeout=Duration.from_seconds(900)),
    )
    return {"reply": reply}
'''

_OPEN = ("RUNNING", "PAUSING", "PAUSED")


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes mean it is already gone."""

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
    """Delete ``name`` until ``reads`` consecutive reads find it absent."""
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
                raise AssertionError(f"log group kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` the call is refused with; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted and answered {answer!r}")


def _poll(read, done, *, budget_s: float, every_s: float = 2.0):
    """Read until ``done(value)`` holds; raise quoting the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"condition not met within {budget_s}s; last read {value!r}")
        time.sleep(every_s)


def _durable_function(ctx, lam, iam, logs) -> str:
    """A durable function whose role may checkpoint only its own executions."""
    fn = ctx.unique_name("sim2real-dpause-")
    role = ctx.unique_name("sim2real-dpause-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
        "Resource": f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}:*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="checkpoint-own", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="checkpoint-own"), "NoSuchEntity"))

    package = io.BytesIO()
    with zipfile.ZipFile(package, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _HANDLER)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn,
                Handler="app.lambda_handler", Code={"ZipFile": package.getvalue()},
                Timeout=30, MemorySize=256,
                DurableConfig={"ExecutionTimeout": 1200, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            # A new role is not assumable at once, and IAM exposes nothing to poll for it.
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120})
    return fn


def _start_waiting(ctx, lam, fn) -> tuple[str, str]:
    """Start an execution and return its ARN and the CallbackId it then waits on."""
    arn = lam.invoke(FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
                     Payload=b"{}", DurableExecutionName=ctx.unique_name("gate-"))[
        "DurableExecutionArn"]
    ctx.on_cleanup(lambda a=arn: _stop_open(lam, a))

    def callback_id():
        try:
            events = lam.get_durable_execution_history(DurableExecutionArn=arn)["Events"]
        except ClientError as exc:
            # A just-started execution can be invisible to reads for a moment.
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return None
            raise
        found = [e["CallbackStartedDetails"]["CallbackId"] for e in events
                 if e.get("CallbackStartedDetails")]
        return found[0] if found else None

    return arn, _poll(callback_id, bool, budget_s=240)


def _stop_open(lam, arn: str) -> None:
    """Stop the execution unless it already ended."""
    if lam.get_durable_execution(DurableExecutionArn=arn)["Status"] in _OPEN:
        lam.stop_durable_execution(DurableExecutionArn=arn)


def _event_types(lam, arn: str) -> list[str]:
    return [e["EventType"] for e in
            lam.get_durable_execution_history(DurableExecutionArn=arn)["Events"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Pausing an already paused execution under a new token is refused and leaves the first pause's
    reason and timeout flag in force; once resumed, the identical request pauses it with its own.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-pause-resume.html
    """
    lam = ctx.client("lambda")
    fn = _durable_function(ctx, lam, ctx.client("iam"), ctx.client("logs"))
    arn, _ = _start_waiting(ctx, lam, fn)

    first = "inventory sync degraded"
    lam.pause_durable_execution(DurableExecutionArn=arn, ClientToken=ctx.unique_name("p1-"),
                                Reason=first)
    _poll(lambda: lam.get_durable_execution(DurableExecutionArn=arn),
          lambda e: e["Status"] == "PAUSED", budget_s=120)

    second = "operator hold"
    second_token = ctx.unique_name("p2-")

    def pause_again():
        return lam.pause_durable_execution(DurableExecutionArn=arn, ClientToken=second_token,
                                           Reason=second, ExecutionTimeoutPaused=False)

    refused = _refusal(pause_again)
    assert refused == ("ResourceConflictException", "Durable Execution is already paused."), (
        f"a second pause of a paused execution answered {refused!r}")
    kept = lam.get_durable_execution(DurableExecutionArn=arn)
    held = kept.get("PauseDetails") or {}
    assert (kept["Status"], held.get("Reason"), held.get("ExecutionTimeoutPaused")) == (
        "PAUSED", first, True), (
        f"the refused pause must leave the first one in force; status {kept['Status']!r}, "
        f"details {held!r}")
    assert _event_types(lam, arn).count("ExecutionPaused") == 1, (
        "the refused pause must record no ExecutionPaused event")

    lam.resume_durable_execution(DurableExecutionArn=arn, Reason="hold lifted")
    _poll(lambda: lam.get_durable_execution(DurableExecutionArn=arn),
          lambda e: e["Status"] == "RUNNING", budget_s=120)
    pause_again()
    repaused = _poll(lambda: lam.get_durable_execution(DurableExecutionArn=arn),
                     lambda e: e["Status"] == "PAUSED", budget_s=120)
    now = repaused.get("PauseDetails") or {}
    assert (now.get("Reason"), now.get("ExecutionTimeoutPaused")) == (second, False), (
        f"the accepted pause must carry its own reason and flag; details {now!r}")
    counted = _poll(lambda: _event_types(lam, arn).count("ExecutionPaused"), lambda n: n >= 2,
                    budget_s=60)
    assert counted == 2, f"two accepted pauses must record two ExecutionPaused events, saw {counted}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
