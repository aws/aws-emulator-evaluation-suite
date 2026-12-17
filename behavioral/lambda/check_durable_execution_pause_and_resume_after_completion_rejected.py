"""durable-execution-pause-and-resume-after-completion-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-execution-pause-and-resume-after-completion-rejected"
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
    """Once a durable execution has succeeded, pausing or resuming it is refused as a terminal state
    and changes nothing, though both calls were accepted while it was still waiting.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_ResumeDurableExecution.html
    """
    lam = ctx.client("lambda")
    fn = _durable_function(ctx, lam, ctx.client("iam"), ctx.client("logs"))
    arn, callback_id = _start_waiting(ctx, lam, fn)

    lam.pause_durable_execution(DurableExecutionArn=arn, ClientToken=ctx.unique_name("live-"))
    _poll(lambda: lam.get_durable_execution(DurableExecutionArn=arn),
          lambda e: e["Status"] == "PAUSED", budget_s=120)
    lam.resume_durable_execution(DurableExecutionArn=arn)
    lam.send_durable_execution_callback_success(CallbackId=callback_id, Result=b'"done"')
    done = _poll(lambda: lam.get_durable_execution(DurableExecutionArn=arn,
                                                   IncludeExecutionData=True),
                 lambda e: e["Status"] not in _OPEN, budget_s=180)
    assert (done["Status"], json.loads(done["Result"])) == ("SUCCEEDED", {"reply": '"done"'}), (
        f"the execution must succeed on its callback; got {done['Status']!r} {done.get('Result')!r}")
    before = _event_types(lam, arn)

    late_pause = _refusal(lambda: lam.pause_durable_execution(
        DurableExecutionArn=arn, ClientToken=ctx.unique_name("late-")))
    assert late_pause == ("ResourceConflictException",
                          "Durable Execution is in a terminal state and cannot be paused."), (
        f"pausing a succeeded execution answered {late_pause!r}")
    late_resume = _refusal(lambda: lam.resume_durable_execution(DurableExecutionArn=arn))
    assert late_resume == ("ResourceConflictException",
                           "Durable Execution is in a terminal state and cannot be resumed."), (
        f"resuming a succeeded execution answered {late_resume!r}")

    after = lam.get_durable_execution(DurableExecutionArn=arn)
    assert after["Status"] == "SUCCEEDED" and not after.get("PauseDetails"), (
        f"the refused calls must leave the execution succeeded and unpaused; got "
        f"{after['Status']!r} with {after.get('PauseDetails')!r}")
    assert _event_types(lam, arn) == before, "the refused calls must add no history events"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
