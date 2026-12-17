"""resume-durable-execution-after-delete-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resume-durable-execution-after-delete-rejected"
GROUP = "durable-pause-resume"
SERVICES = ["lambda"]

_APPROVAL_FLOW = '''
import json

from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration, WaitForCallbackConfig


def _notify(callback_id, step_context):
    return None


@durable_execution
def handler(event, context: DurableContext):
    verdict = context.wait_for_callback(
        _notify, name="await-approval",
        config=WaitForCallbackConfig(timeout=Duration.from_seconds(300)))
    if isinstance(verdict, (bytes, bytearray)):
        verdict = verdict.decode("utf-8")
    if isinstance(verdict, str):
        verdict = json.loads(verdict)
    return {"ticket": event["ticket"], "verdict": verdict}
'''

_VERDICT = {"approved": False, "reviewer": "ops"}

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


def _refusal(call) -> tuple:
    """The (code, message) ``call`` is refused with; an unexpected success raises."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call answered {result!r}")


def _until(read, done, what: str, budget_s: float = 150.0):
    """Re-read until ``done(value)`` holds; raise naming ``what`` and the last value otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _status(lam, arn: str) -> str:
    return lam.get_durable_execution(DurableExecutionArn=arn)["Status"]


def _history(lam, arn: str) -> list:
    """Every history event of ``arn``; empty while the new execution's record is not yet readable."""
    events, marker = [], None
    while True:
        kwargs = {"DurableExecutionArn": arn, "IncludeExecutionData": False, "MaxItems": 100}
        if marker:
            kwargs["Marker"] = marker
        try:
            page = lam.get_durable_execution_history(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException" and not events:
                return []
            raise
        events.extend(page["Events"])
        marker = page.get("NextMarker")
        if not marker:
            return events


def _read_gone(lam, arn: str):
    """The (code, message) GetDurableExecution answers once the deleted execution is unreadable."""
    def read():
        try:
            return lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    return _until(read, lambda v: isinstance(v, tuple), "the deleted execution unreadable")


def _stop_if_live(lam, arn: str) -> None:
    if _status(lam, arn) in ("RUNNING", "PAUSED", "PAUSING"):
        lam.stop_durable_execution(DurableExecutionArn=arn)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ResumeDurableExecution on an execution that was paused, resumed, finished and then deleted
    is refused with ResourceNotFoundException, though the same ARN resumed while it existed.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-pause-resume.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-delete.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-rsdel-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_TRUST,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="approval-run", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
            "lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState",
            "logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]}],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="approval-run"), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-rsdel-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("approval.py", _APPROVAL_FLOW)
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="approval.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=30, MemorySize=256,
                DurableConfig={"ExecutionTimeout": 900, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A new role is assumable by Lambda only after IAM propagates it; no read reports that.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    ticket = ctx.unique_name("t-")
    started = lam.invoke(FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
                         Payload=json.dumps({"ticket": ticket}).encode(),
                         DurableExecutionName=ctx.unique_name("approval-"))
    assert started["StatusCode"] == 202, f"Invoke Event answered {started['StatusCode']!r}"
    arn = started["DurableExecutionArn"]
    ctx.on_cleanup(_teardown(lambda: _stop_if_live(lam, arn), "ResourceNotFoundException"))

    events = _until(lambda: _history(lam, arn),
                    lambda evs: any(e["EventType"] == "CallbackStarted" for e in evs),
                    "the CallbackStarted history event")
    callback_id = next(e["CallbackStartedDetails"]["CallbackId"] for e in events
                       if e["EventType"] == "CallbackStarted")

    # While the execution exists, the same ARN pauses and resumes.
    lam.pause_durable_execution(DurableExecutionArn=arn, Reason="hold for review")
    paused = _until(lambda: _status(lam, arn), lambda s: s == "PAUSED", "status PAUSED")
    assert paused == "PAUSED", f"the paused execution reads {paused!r}"
    lam.resume_durable_execution(DurableExecutionArn=arn, Reason="review done")
    resumed = _until(lambda: _status(lam, arn), lambda s: s == "RUNNING", "status RUNNING")
    assert resumed == "RUNNING", f"the resumed execution reads {resumed!r}"

    lam.send_durable_execution_callback_success(CallbackId=callback_id,
                                                Result=json.dumps(_VERDICT).encode())
    done = _until(lambda: lam.get_durable_execution(DurableExecutionArn=arn),
                  lambda e: e["Status"] != "RUNNING", "a terminal status")
    assert done["Status"] == "SUCCEEDED", f"the execution ended {done['Status']!r}"
    assert json.loads(done["Result"]) == {"ticket": ticket, "verdict": _VERDICT}, (
        f"the execution Result was {done['Result']!r}"
    )

    lam.delete_durable_execution(DurableExecutionArn=arn)
    gone = _read_gone(lam, arn)
    assert gone == ("ResourceNotFoundException", "Durable Execution does not exist"), (
        f"GetDurableExecution of the deleted execution answered {gone!r}"
    )

    got = _refusal(lambda: lam.resume_durable_execution(DurableExecutionArn=arn,
                                                        Reason="late resume"))
    assert got == ("ResourceNotFoundException", "Durable Execution does not exist"), (
        f"ResumeDurableExecution of the deleted execution answered {got!r}"
    )
    still = _refusal(lambda: lam.get_durable_execution(DurableExecutionArn=arn))
    assert still == gone, f"the refused resume changed the deleted execution's read to {still!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
