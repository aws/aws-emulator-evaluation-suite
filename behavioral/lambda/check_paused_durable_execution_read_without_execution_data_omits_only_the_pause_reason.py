"""paused-durable-execution-read-without-execution-data-omits-only-the-pause-reason."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "paused-durable-execution-read-without-execution-data-omits-only-the-pause-reason"
GROUP = "durable-execution-pause"
SERVICES = ["lambda"]

_WORKFLOW = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration


@durable_execution
def handler(event, context: DurableContext):
    context.wait(Duration.from_seconds(event["parkSeconds"]), name="park")
    return {"order": event["order"]}
'''

_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}

_ENDED = ("SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED")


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
                    budget_s: float = 120.0) -> None:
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


def _delete_function_and_wait(lam, name: str, budget_s: float = 120.0) -> None:
    """Delete the function, then read until it is gone, so its role outlives the deletion."""
    try:
        lam.delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"function still readable {budget_s}s after its delete")
        time.sleep(2)


def _end_execution(lam, arn: str, budget_s: float = 120.0) -> None:
    """Stop the execution if it is still open and read until it reaches an ended status."""
    try:
        status = lam.get_durable_execution(
            DurableExecutionArn=arn, IncludeExecutionData=False)["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if status in _ENDED:
        return
    try:
        lam.stop_durable_execution(DurableExecutionArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceConflictException":
            raise
    _status_until(lam, arn, _ENDED, budget_s)


def _status_until(lam, arn: str, wanted: tuple, budget_s: float = 120.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        cur = lam.get_durable_execution(DurableExecutionArn=arn, IncludeExecutionData=False)
        if cur["Status"] in wanted:
            return cur
        if time.monotonic() > deadline:
            raise AssertionError(f"execution status {cur['Status']!r} never reached {wanted!r}")
        time.sleep(2)


def _history_types(lam, arn: str) -> list:
    kinds: list = []
    kwargs = {"DurableExecutionArn": arn, "IncludeExecutionData": False}
    while True:
        page = lam.get_durable_execution_history(**kwargs)
        kinds.extend(e["EventType"] for e in page.get("Events", []))
        if not page.get("NextMarker"):
            return kinds
        kwargs["Marker"] = page["NextMarker"]


def _execution_role(ctx, fn_name: str) -> str:
    """A role allowing the workflow to checkpoint and read its own executions, and nothing more."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-pzread-role-")
    arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_ASSUME),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    function_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
             "Resource": [function_arn, f"{function_arn}:*"]},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="checkpoint-only",
                        PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="checkpoint-only"),
        "NoSuchEntity"))
    return arn


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A paused durable execution reports PauseDetails on every read, but carries the pause Reason
    and its input only when IncludeExecutionData is true, which is the default.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-pzread-fn-")
    role = _execution_role(ctx, fn)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("workflow.py", _WORKFLOW)
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role, Handler="workflow.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=30, MemorySize=128,
                DurableConfig={"ExecutionTimeout": 900, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A just-created role is not assumable by Lambda for a few seconds.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda: _delete_function_and_wait(lam, fn))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    order = ctx.unique_name("order-")
    payload = {"order": order, "parkSeconds": 600}
    started = lam.invoke(FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
                         DurableExecutionName=ctx.unique_name("run-"),
                         Payload=json.dumps(payload).encode())
    assert started["StatusCode"] == 202, f"durable start answered {started['StatusCode']!r}"
    arn = started.get("DurableExecutionArn")
    assert arn, f"the asynchronous durable start returned no DurableExecutionArn: {sorted(started)!r}"
    ctx.on_cleanup(lambda: _end_execution(lam, arn))

    # Pause once the workflow is parked in its wait, so no invocation is in flight.
    deadline = time.monotonic() + 120
    while "InvocationCompleted" not in _history_types(lam, arn):
        assert time.monotonic() < deadline, "the workflow never completed its first invocation"
        time.sleep(2)

    reason = f"downstream ledger maintenance {ctx.unique_name('w-')}"
    lam.pause_durable_execution(DurableExecutionArn=arn, Reason=reason,
                                ExecutionTimeoutPaused=False)
    _status_until(lam, arn, ("PAUSED",))

    full = lam.get_durable_execution(DurableExecutionArn=arn)
    lean = lam.get_durable_execution(DurableExecutionArn=arn, IncludeExecutionData=False)
    explicit = lam.get_durable_execution(DurableExecutionArn=arn, IncludeExecutionData=True)

    for label, read in (("default", full), ("explicit true", explicit)):
        details = read.get("PauseDetails") or {}
        assert read["Status"] == "PAUSED" and read.get("ExecutionDataIncluded") is True, (
            f"{label} read: Status {read['Status']!r}, "
            f"ExecutionDataIncluded {read.get('ExecutionDataIncluded')!r}"
        )
        assert details.get("Reason") == reason and details.get("ExecutionTimeoutPaused") is False, (
            f"{label} read: PauseDetails Reason matches {details.get('Reason') == reason}, "
            f"ExecutionTimeoutPaused {details.get('ExecutionTimeoutPaused')!r}"
        )
        assert json.loads(read.get("InputPayload") or "null") == payload, (
            f"{label} read: InputPayload {read.get('InputPayload')!r} is not the start payload"
        )

    lean_details = lean.get("PauseDetails")
    assert lean["Status"] == "PAUSED" and lean.get("ExecutionDataIncluded") is False, (
        f"lean read: Status {lean['Status']!r}, "
        f"ExecutionDataIncluded {lean.get('ExecutionDataIncluded')!r}"
    )
    assert lean_details is not None, f"lean read of a PAUSED execution has no PauseDetails: {sorted(lean)!r}"
    assert "Reason" not in lean_details, (
        f"lean read carried the pause reason: Reason present, keys {sorted(lean_details)!r}"
    )
    assert (lean_details.get("ExecutionTimeoutPaused"), lean_details.get("PauseRequestTimestamp")) == (
        False, full["PauseDetails"]["PauseRequestTimestamp"]), (
        f"lean PauseDetails {lean_details!r} disagree with the full read's timeout flag and timestamp"
    )
    assert "InputPayload" not in lean, "lean read carried the execution's InputPayload"

    lam.resume_durable_execution(DurableExecutionArn=arn, Reason="ledger available")
    resumed = _status_until(lam, arn, ("RUNNING",))
    assert "PauseDetails" not in resumed, (
        f"a resumed RUNNING execution still reports PauseDetails {resumed.get('PauseDetails')!r}"
    )
    again = lam.get_durable_execution(DurableExecutionArn=arn)
    assert again["Status"] == "RUNNING" and "PauseDetails" not in again, (
        f"default read after resume: Status {again['Status']!r}, "
        f"PauseDetails present {'PauseDetails' in again}"
    )

    lam.stop_durable_execution(DurableExecutionArn=arn)
    stopped = _status_until(lam, arn, _ENDED)
    assert stopped["Status"] == "STOPPED" and "PauseDetails" not in stopped, (
        f"after StopDurableExecution: Status {stopped['Status']!r}, "
        f"PauseDetails present {'PauseDetails' in stopped}"
    )
    _delete_function_and_wait(lam, fn)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
