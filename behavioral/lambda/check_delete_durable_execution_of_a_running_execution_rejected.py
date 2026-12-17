"""delete-durable-execution-of-a-running-execution-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-durable-execution-of-a-running-execution-rejected"
GROUP = "durable-delete"
SERVICES = ["lambda"]

_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration, WaitForCallbackConfig


def _hand_off(callback_id, callback_context):
    return None


@durable_execution
def handler(event, context: DurableContext):
    context.wait_for_callback(
        _hand_off,
        name="hold",
        config=WaitForCallbackConfig(timeout=Duration.from_seconds(600)),
    )
    return {"done": True}
'''

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_BASIC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_OPEN = ("RUNNING", "PAUSING", "PAUSED")


def _teardown(undo, *not_found: str):
    """Cleanup that runs ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 2, interval_s: float = 2.0,
                    budget_s: float = 10.0) -> None:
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


def _until(probe, what: str, budget_s: float = 180.0, every_s: float = 2.0):
    """First truthy ``probe()`` result; raises naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {budget_s}s waiting for {what}")
        time.sleep(every_s)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _make_role(ctx, iam, fn: str) -> str:
    """An execution role with log writes plus checkpoint and state reads on ``fn`` only."""
    name = ctx.unique_name("sim2real-delx-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_BASIC), "NoSuchEntity"))
    scope = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}:*"
    iam.put_role_policy(
        RoleName=name, PolicyName="durable-checkpoints",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
            "Resource": scope,
        }]}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="durable-checkpoints"),
        "NoSuchEntity"))
    return arn


def _delete_function(lam, fn: str, wait_s: float = 40.0) -> None:
    """DeleteFunction, then wait until reads find it gone before its role is removed."""
    lam.delete_function(FunctionName=fn)
    deadline = time.monotonic() + wait_s
    while True:
        try:
            lam.get_function(FunctionName=fn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"function still readable {wait_s}s after its delete")
        time.sleep(2)


def _create_function(ctx, lam, fn: str, role_arn: str) -> None:
    """CreateFunction, retrying only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _package()}, Timeout=30,
                DurableConfig={"ExecutionTimeout": 900, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or \
                    "cannot be assumed" not in msg or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: _delete_function(lam, fn), "ResourceNotFoundException"))
    _until(lambda: lam.get_function_configuration(FunctionName=fn)["State"] == "Active",
           "the function to become Active", 120)


def _history_if_visible(lam, arn: str) -> list:
    """The history, or no events while a just-started execution is not yet readable."""
    try:
        return _history(lam, arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise


def _history(lam, arn: str) -> list:
    events, marker = [], None
    while True:
        kw = {"DurableExecutionArn": arn, "MaxItems": 1000}
        if marker:
            kw["Marker"] = marker
        page = lam.get_durable_execution_history(**kw)
        events.extend(page.get("Events", []))
        marker = page.get("NextMarker")
        if not marker:
            return events


def _types(events: list) -> list:
    return [e.get("EventType") for e in events]


def _stop_if_open(lam, arn: str) -> None:
    """Stop the execution unless it already closed, so no paused execution outlives the check."""
    status = lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
    if status in _OPEN:
        lam.stop_durable_execution(DurableExecutionArn=arn)


def _delete_once_closed(lam, arn: str) -> dict:
    """DeleteDurableExecution, retried while Lambda still records the stop as in progress."""
    for attempt in range(10):
        try:
            return lam.delete_durable_execution(DurableExecutionArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceConflictException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {got!r}")


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole", "dp:api", "plane:data")
def run(ctx) -> None:
    """DeleteDurableExecution refuses an execution that is still RUNNING and leaves it running;
    once StopDurableExecution closes it, the same delete is accepted and the execution is gone.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_DeleteDurableExecution.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-delx-fn-")
    name = ctx.unique_name("run-")

    # Registered first so it runs last, after the function and role are gone.
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    role_arn = _make_role(ctx, iam, fn)
    _create_function(ctx, lam, fn, role_arn)

    started = lam.invoke(
        FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
        DurableExecutionName=name, Payload=b"{}",
    )
    assert started["StatusCode"] == 202, f"async durable invoke gave {started['StatusCode']!r}"
    arn = started["DurableExecutionArn"]
    ctx.on_cleanup(_teardown(lambda: _stop_if_open(lam, arn), "ResourceNotFoundException"))
    _until(lambda: any(ev.get("CallbackStartedDetails") for ev in _history_if_visible(lam, arn)),
           "the execution to start waiting on its callback")

    def listed():
        page = lam.list_durable_executions_by_function(FunctionName=fn, DurableExecutionName=name)
        return [e["DurableExecutionArn"] for e in page["DurableExecutions"]]

    _until(lambda: arn in listed(), "the running execution to appear in the function's list")
    open_msg = "Durable Execution is not in a terminal state and cannot be deleted."
    gone_msg = "Durable Execution does not exist"
    got = _refusal(lambda: lam.delete_durable_execution(DurableExecutionArn=arn))
    assert got == ("ResourceConflictException", open_msg), (
        f"deleting a RUNNING execution gave {got!r}")
    status = lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
    assert status == "RUNNING", f"the refused delete left the execution {status!r}"

    lam.stop_durable_execution(DurableExecutionArn=arn)
    _until(lambda: lam.get_durable_execution(DurableExecutionArn=arn)["Status"] == "STOPPED",
           "the stopped execution to report STOPPED")
    accepted = _delete_once_closed(lam, arn)
    assert accepted["ResponseMetadata"]["HTTPStatusCode"] == 202, (
        f"delete of a closed execution answered {accepted['ResponseMetadata']['HTTPStatusCode']!r}")
    assert "DeletionRequestTimestamp" in accepted, f"delete response keys {sorted(accepted)!r}"

    def read_missing():
        try:
            lam.get_durable_execution(DurableExecutionArn=arn)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        return None

    got = _until(read_missing, "the deleted execution to read as not found", 300, 3)
    assert got == ("ResourceNotFoundException", gone_msg), f"reading the deleted execution gave {got!r}"
    got = _refusal(lambda: lam.get_durable_execution_history(DurableExecutionArn=arn))
    assert got == ("ResourceNotFoundException", gone_msg), f"its history read gave {got!r}"
    got = _refusal(lambda: lam.delete_durable_execution(DurableExecutionArn=arn))
    assert got == ("ResourceNotFoundException", gone_msg), f"a second delete gave {got!r}"

    _until(lambda: arn not in listed(), "the deleted execution to leave the function's list", 120, 3)

    # A durable function's delete settles slowly; finish it here rather than in teardown.
    _delete_function(lam, fn, 240.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
