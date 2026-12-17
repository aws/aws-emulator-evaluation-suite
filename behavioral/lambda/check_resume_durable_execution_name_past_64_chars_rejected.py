"""resume-durable-execution-name-past-64-chars-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resume-durable-execution-name-past-64-chars-rejected"
GROUP = "durable-execution"
SERVICES = ["lambda"]

_NAME_MAX = 64

# The handler sleeps durably, then echoes the ticket it was started with.
_HANDLER = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration


@durable_execution
def handler(event, context: DurableContext):
    context.wait(Duration.from_seconds(25), name="cool-off")
    return {"ticket": event["ticket"]}
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 15, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete ``name`` until it stays absent for about 30 s of reads.

    A log batch the runtime buffered can recreate the group several seconds after the delete.
    """
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _zip(source: str) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("ticket.py", source)
    return out.getvalue()


def _wait_s(ctx, cap_s: float) -> float:
    """``cap_s``, cut to what is left of the check's budget less a reserve for teardown."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 90.0))


def _poll(ctx, read, done, cap_s: float, what: str):
    """Call ``read()`` until ``done(value)``; raise naming ``what`` when the wait runs out."""
    deadline = time.monotonic() + _wait_s(ctx, cap_s)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {what}; last read {value!r}")
        time.sleep(2)


def _role(ctx, iam, fn: str) -> str:
    """An execution role allowed to write the function's logs and checkpoint its executions."""
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    name = ctx.unique_name("sim2real-drsn-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    base = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    group = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn}"
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup"], "Resource": group},
        {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"{group}:*"},
        {"Effect": "Allow",
         "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
         "Resource": [base, f"{base}:*"]},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="ticket-runtime",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="ticket-runtime"),
        "NoSuchEntity"))
    return arn


def _function(ctx, lam, logs, fn: str, role_arn: str) -> None:
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="ticket.handler",
                Code={"ZipFile": _zip(_HANDLER)}, Timeout=30, MemorySize=256,
                DurableConfig={"ExecutionTimeout": 900, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # Lambda cannot assume a freshly created role until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _status(lam, arn: str):
    try:
        return lam.get_durable_execution(DurableExecutionArn=arn)
    except ClientError as exc:
        # A just-started execution may not be readable at once.
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return {"Status": None}
        raise


def _refusal(call) -> tuple:
    """(code, message) of the ClientError ``call`` raises; a success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _history(lam, arn: str) -> list:
    events: list = []
    kwargs = {"DurableExecutionArn": arn, "IncludeExecutionData": True}
    while True:
        page = lam.get_durable_execution_history(**kwargs)
        events.extend(page["Events"])
        if not page.get("NextMarker"):
            return events
        kwargs["Marker"] = page["NextMarker"]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ResumeDurableExecution refuses an ARN whose execution name passes 64 characters as an invalid
    durable execution ARN, answers not-found at 64, and the paused execution stays PAUSED until
    its own ARN resumes it to completion.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_ResumeDurableExecution.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-drsn-fn-")
    _function(ctx, lam, logs, fn, _role(ctx, ctx.client("iam"), fn))

    ticket = ctx.unique_name("t-")
    started = lam.invoke(
        FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
        Payload=json.dumps({"ticket": ticket}).encode(),
        DurableExecutionName=ctx.unique_name("sim2real-drsn-run-"),
    )
    assert started["StatusCode"] == 202, f"starting the execution answered {started['StatusCode']!r}"
    arn = started["DurableExecutionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.stop_durable_execution(DurableExecutionArn=arn),
                             "ResourceNotFoundException"))

    _poll(ctx, lambda: _status(lam, arn)["Status"], lambda s: s == "RUNNING", 120,
          "the execution to read RUNNING")
    lam.pause_durable_execution(DurableExecutionArn=arn)
    paused = _poll(ctx, lambda: _status(lam, arn)["Status"], lambda s: s not in ("RUNNING", "PAUSING"),
                   180, "the pause to settle")
    assert paused == "PAUSED", f"the paused execution settled as {paused!r}, not PAUSED"

    qualified, tail = arn.split("/durable-execution/")
    run_name, run_id = tail.split("/")
    assert run_name and run_id, f"the execution ARN has no name and id after its qualifier: {arn!r}"

    at_limit = f"{qualified}/durable-execution/{'r' * _NAME_MAX}/{run_id}"
    got = _refusal(lambda: lam.resume_durable_execution(DurableExecutionArn=at_limit))
    assert got == ("ResourceNotFoundException", "Durable Execution does not exist"), (
        f"a {_NAME_MAX}-character execution name is well formed and unknown; resuming it gave {got!r}"
    )

    past_limit = f"{qualified}/durable-execution/{'r' * (_NAME_MAX + 1)}/{run_id}"
    got = _refusal(lambda: lam.resume_durable_execution(DurableExecutionArn=past_limit))
    assert got == ("InvalidParameterValueException",
                   f"Invalid durable execution arn: '{past_limit}'"), (
        f"a {_NAME_MAX + 1}-character execution name should be an invalid ARN; resuming gave {got!r}"
    )

    still = _status(lam, arn)["Status"]
    assert still == "PAUSED", f"after the two refused resumes the execution reads {still!r}"

    lam.resume_durable_execution(DurableExecutionArn=arn)
    final = _poll(ctx, lambda: _status(lam, arn), lambda d: d["Status"] not in
                  ("RUNNING", "PAUSING", "PAUSED"), 240, "the resumed execution to finish")
    assert final["Status"] == "SUCCEEDED", (
        f"the resumed execution ended {final['Status']!r} with error {final.get('Error')!r}"
    )
    assert json.loads(final["Result"]) == {"ticket": ticket}, f"result was {final['Result']!r}"

    kinds = [e["EventType"] for e in _history(lam, arn)]
    assert (kinds.count("ExecutionPaused"), kinds.count("ExecutionResumed")) == (1, 1), (
        f"one pause and only the accepted resume belong in the history; events were {kinds!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
