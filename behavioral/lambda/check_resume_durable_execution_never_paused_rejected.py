"""resume-durable-execution-never-paused-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resume-durable-execution-never-paused-rejected"
GROUP = "durable-pause-resume"
SERVICES = ["lambda"]

_PROGRAM = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration


@durable_execution
def handler(event, context: DurableContext):
    context.wait(Duration.from_seconds(int(event["idle"])))
    return {"idled": event["idle"]}
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_function(lam, fn: str, budget_s: float = 420.0) -> None:
    """Delete the function and wait until it reads not found: the delete finishes in the
    background, and its role must not be removed before then."""
    try:
        lam.delete_function(FunctionName=fn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline, pause = time.monotonic() + budget_s, 5.0
    while True:
        try:
            lam.get_function(FunctionName=fn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the function still read back {budget_s}s after its delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete ``name`` until several reads in a row find it absent; a late flush can recreate it."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < reads:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} kept returning for {budget_s}s")
            time.sleep(interval_s)


def _archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("idle.py", _PROGRAM)
    return buf.getvalue()


def _assumable_role(ctx, fn: str) -> str:
    """An execution role limited to this function's log group and its own checkpoints."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-dres-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    part = arn.split(":")[1]
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"arn:{part}:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn}*"},
        {"Effect": "Allow",
         "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
         "Resource": f"arn:{part}:lambda:{ctx.region}:{ctx.account}:function:{fn}*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="idle-checkpoints",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="idle-checkpoints"),
        "NoSuchEntity"))
    # fixed-wait: IAM gives no signal that a fresh inline policy is in force
    time.sleep(8)
    return arn


def _publish(lam, **kwargs) -> None:
    """CreateFunction, retried with backoff only while the role is not assumable yet."""
    wait = 2.0
    for attempt in range(10):
        try:
            lam.create_function(**kwargs)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidParameterValueException"
                    or "cannot be assumed" not in err.get("Message", "") or attempt == 9):
                raise
            time.sleep(wait)
            wait = min(wait * 1.5, 10.0)


def _end(lam, arn: str, reads: int = 25) -> None:
    """Stop the execution if it is open, delete it once it has ended and wait until it reads not
    found, so the function delete leaves nothing behind; a fresh ARN may miss before it is seen."""
    stop_sent = delete_sent = False
    misses, delay = 0, 2.0
    for _ in range(reads):
        try:
            status = lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            misses += 1
            if delete_sent or misses >= 3:
                return
        else:
            misses = 0
            if status in ("RUNNING", "PAUSING", "PAUSED"):
                if not stop_sent:
                    stop_sent = True
                    try:
                        lam.stop_durable_execution(DurableExecutionArn=arn)
                    except ClientError as exc:
                        if exc.response["Error"]["Code"] != "ResourceConflictException":
                            raise
            elif status != "DELETING" and not delete_sent:
                try:
                    lam.delete_durable_execution(DurableExecutionArn=arn)
                    delete_sent = True
                except ClientError as exc:
                    code = exc.response["Error"]["Code"]
                    if code == "ResourceNotFoundException":
                        return
                    if code != "ResourceConflictException":
                        raise
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)
    raise AssertionError(f"the execution was not stopped and deleted within {reads} reads")


def _status_outside(lam, arn: str, states, budget_s: float = 120.0) -> dict:
    """GetDurableExecution once the status is not one of ``states``."""
    deadline = time.monotonic() + budget_s
    last = None
    while time.monotonic() < deadline:
        last = lam.get_durable_execution(DurableExecutionArn=arn)
        if last["Status"] not in states:
            return last
        time.sleep(2)
    raise AssertionError(f"the status stayed in {states!r} for {budget_s}s: {last!r}")


def _kinds(lam, arn: str) -> list:
    events, marker = [], None
    while True:
        page = lam.get_durable_execution_history(
            DurableExecutionArn=arn, **({"Marker": marker} if marker else {}))
        events.extend(e["EventType"] for e in page.get("Events", []))
        marker = page.get("NextMarker")
        if not marker:
            return events


def _idling(lam, arn: str, budget_s: float = 90.0) -> None:
    """Poll the history until the wait has started."""
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            if "WaitStarted" in _kinds(lam, arn):
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        time.sleep(1)
    raise AssertionError(f"no WaitStarted event within {budget_s}s")


def _resumed_history(lam, arn: str, budget_s: float = 60.0) -> list:
    """The history's event types once it records a resume; the history may trail the status."""
    deadline = time.monotonic() + budget_s
    while True:
        kinds = _kinds(lam, arn)
        if "ExecutionResumed" in kinds or time.monotonic() > deadline:
            return kinds
        time.sleep(2)


def _refusal(call) -> tuple:
    """(code, HTTP status, message) of the refusal ``call`` raises; a success raises."""
    try:
        answer = call()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"].get("Message", ""))
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ResumeDurableExecution of a running execution that was never paused is refused as a conflict
    and records nothing, while the same resume of that execution once paused is accepted.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-pause-resume.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-behav-dres-fn-")
    # Registered first so it runs last, once the role that lets Lambda write logs is gone.
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    role = _assumable_role(ctx, fn)

    _publish(lam, FunctionName=fn, Runtime="python3.13", Handler="idle.handler", Role=role,
             Code={"ZipFile": _archive()}, Timeout=30,
             DurableConfig={"ExecutionTimeout": 600, "RetentionPeriodInDays": 1},
             Tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _drop_function(lam, fn))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 90})

    started = lam.invoke(FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
                         DurableExecutionName=ctx.unique_name("dres-"),
                         Payload=json.dumps({"idle": 300}).encode())
    assert started["StatusCode"] == 202, f"async start answered {started['StatusCode']!r}"
    arn = started["DurableExecutionArn"]
    ctx.on_cleanup(lambda: _end(lam, arn))
    _idling(lam, arn)
    assert lam.get_durable_execution(DurableExecutionArn=arn)["Status"] == "RUNNING", (
        "the execution left RUNNING before the resume was sent")

    got = _refusal(lambda: lam.resume_durable_execution(DurableExecutionArn=arn))
    want = ("ResourceConflictException", 409,
            "Durable Execution is not paused and cannot be resumed.")
    assert got == want, f"resume of a never-paused execution: expected {want!r}, got {got!r}"
    after = lam.get_durable_execution(DurableExecutionArn=arn)
    assert after["Status"] == "RUNNING" and "PauseDetails" not in after, (
        f"after the refused resume: status {after['Status']!r}, "
        f"PauseDetails {after.get('PauseDetails')!r}")
    kinds = _kinds(lam, arn)
    assert "ExecutionResumed" not in kinds, f"the refused resume was recorded: {kinds!r}"

    lam.pause_durable_execution(DurableExecutionArn=arn)
    paused = _status_outside(lam, arn, ("RUNNING", "PAUSING"))
    assert paused["Status"] == "PAUSED", f"after the pause the status is {paused['Status']!r}"
    lam.resume_durable_execution(DurableExecutionArn=arn)
    resumed = _status_outside(lam, arn, ("PAUSED", "PAUSING"))
    assert resumed["Status"] == "RUNNING", f"after the resume the status is {resumed['Status']!r}"
    kinds = _resumed_history(lam, arn)
    assert kinds.count("ExecutionPaused") == 1 and kinds.count("ExecutionResumed") == 1, (
        f"pause and resume events after the accepted resume: {kinds!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
