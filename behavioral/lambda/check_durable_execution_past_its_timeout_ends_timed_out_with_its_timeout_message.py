"""durable-execution-past-its-timeout-ends-timed-out-with-its-timeout-message."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-execution-past-its-timeout-ends-timed-out-with-its-timeout-message"
GROUP = "visibility-timeout-ttl"
SERVICES = ["lambda"]

_EXECUTION_TIMEOUT_S = 10

_SOURCE = """\
from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration


@durable_execution
def handler(event, context: DurableContext):
    context.wait(Duration.from_seconds(int(event["hold"])))
    return {"held": int(event["hold"])}
"""

_DONE = {"SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED"}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("flow.py", source)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_role(ctx, iam, fn_arn: str) -> str:
    """Execution role granting only the checkpoint and state reads its own executions need."""
    name = ctx.unique_name("sim2real-behav-dto-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
                "Resource": [fn_arn, f"{fn_arn}:*"],
            }
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="durable-state", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="durable-state"),
            "NoSuchEntity",
        )
    )
    return arn


def _create_function(ctx, lam, name: str, role_arn: str) -> None:
    """CreateFunction, retried only while Lambda cannot yet assume the new role."""
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="flow.handler",
                Code={"ZipFile": _zip(_SOURCE)},
                Timeout=30,
                DurableConfig={
                    "ExecutionTimeout": _EXECUTION_TIMEOUT_S,
                    "RetentionPeriodInDays": 1,
                },
                Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 10))


def _wait_active(lam, name: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    state = None
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        state = cfg.get("State")
        if state == "Active":
            return
        assert state != "Failed", f"function entered Failed: {cfg.get('StateReason')!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"function not Active within {budget_s:.0f}s, last State={state!r}")
        time.sleep(2)


def _start(lam, name: str, execution: str, hold_s: int) -> str:
    resp = lam.invoke(
        FunctionName=name,
        Qualifier="$LATEST",
        InvocationType="Event",
        DurableExecutionName=execution,
        Payload=json.dumps({"hold": hold_s}).encode(),
    )
    assert resp["StatusCode"] == 202, f"asynchronous Invoke answered {resp['StatusCode']!r}"
    arn = resp.get("DurableExecutionArn")
    assert arn, f"asynchronous Invoke of a durable function returned no DurableExecutionArn: {resp!r}"
    return arn


def _stop_unless_done(lam, arn: str) -> None:
    """Stop an execution the check started if it is still running, so nothing outlives the check."""
    try:
        status = lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if status not in _DONE:
        lam.stop_durable_execution(DurableExecutionArn=arn)
        _settle(lam, arn, 60.0)


def _settle(lam, arn: str, budget_s: float) -> str:
    """Poll GetDurableExecution until the execution reaches a terminal status."""
    deadline = time.monotonic() + budget_s
    status = None
    while True:
        try:
            status = lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if status in _DONE:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"execution not terminal within {budget_s:.0f}s, last {status!r}")
        time.sleep(2)


def _history(lam, arn: str) -> list:
    events: list = []
    kwargs = {"DurableExecutionArn": arn, "IncludeExecutionData": True, "MaxItems": 100}
    while True:
        page = lam.get_durable_execution_history(**kwargs)
        events.extend(page["Events"])
        if not page.get("NextMarker"):
            return events
        kwargs["Marker"] = page["NextMarker"]


# timing:real-time — workflow: 10 s https://docs.aws.amazon.com/lambda/latest/dg/durable-basic-concepts.html
@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "dp:api",
    "plane:data",
    "timing:real-time",
)
def run(ctx) -> None:
    """A durable execution still waiting at its ExecutionTimeout ends TIMED_OUT with a closing
    ExecutionTimedOut event and an error naming the timeout, while a twin inside it succeeds.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-basic-concepts.html
    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_GetDurableExecutionHistory.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    account = ctx.client("sts").get_caller_identity()["Account"]

    name = ctx.unique_name("sim2real-behav-dto-")
    fn_arn = f"arn:aws:lambda:{ctx.region}:{account}:function:{name}"
    # The role grants no CloudWatch Logs actions, so the function never creates a log group.
    role_arn = _make_role(ctx, iam, fn_arn)
    _create_function(ctx, lam, name, role_arn)
    _wait_active(lam, name, max(30.0, min(180.0, _time_left(ctx) - 240.0)))

    # The twin holds 1 s, well inside the timeout; the subject holds far past it.
    short_arn = _start(lam, name, ctx.unique_name("short-"), 1)
    ctx.on_cleanup(lambda a=short_arn: _stop_unless_done(lam, a))
    long_arn = _start(lam, name, ctx.unique_name("long-"), 600)
    ctx.on_cleanup(lambda a=long_arn: _stop_unless_done(lam, a))

    short_status = _settle(lam, short_arn, max(30.0, min(180.0, _time_left(ctx) - 150.0)))
    assert short_status == "SUCCEEDED", (
        f"a 1 s wait inside a {_EXECUTION_TIMEOUT_S} s ExecutionTimeout must succeed; "
        f"status {short_status!r}"
    )
    short_types = [e["EventType"] for e in _history(lam, short_arn)]
    assert "ExecutionSucceeded" in short_types and "ExecutionTimedOut" not in short_types, (
        f"the twin's history must end in ExecutionSucceeded with no timeout; types {short_types!r}"
    )

    long_status = _settle(lam, long_arn, max(30.0, min(240.0, _time_left(ctx) - 90.0)))
    assert long_status == "TIMED_OUT", (
        f"a 600 s wait under a {_EXECUTION_TIMEOUT_S} s ExecutionTimeout must end TIMED_OUT; "
        f"status {long_status!r}"
    )
    events = _history(lam, long_arn)
    types = [e["EventType"] for e in events]
    timed_out = [e for e in events if e["EventType"] == "ExecutionTimedOut"]
    assert len(timed_out) == 1, f"expected one ExecutionTimedOut event; types {types!r}"
    assert types[-1] == "ExecutionTimedOut", f"ExecutionTimedOut must close the history; {types!r}"
    assert "ExecutionSucceeded" not in types and "WaitSucceeded" not in types, (
        f"a timed-out execution's wait must not complete; types {types!r}"
    )
    details = timed_out[0].get("ExecutionTimedOutDetails")
    assert details == {}, f"ExecutionTimedOutDetails carried {details!r}, expected an empty object"

    # The execution itself reports why it ended, naming the configured timeout.
    record = lam.get_durable_execution(DurableExecutionArn=long_arn)
    assert record.get("Error") == {
        "ErrorMessage": f"Execution timed out after {_EXECUTION_TIMEOUT_S} seconds."
    }, f"GetDurableExecution reported Error {record.get('Error')!r}"
    lasted = (record["EndTimestamp"] - record["StartTimestamp"]).total_seconds()
    # elapsed-bound: the timeout is a "not before" contract on the service's own timestamps.
    assert lasted >= _EXECUTION_TIMEOUT_S - 1, (
        f"the execution ended {lasted:.3f}s after it started, before its {_EXECUTION_TIMEOUT_S} s timeout"
    )
    twin = lam.get_durable_execution(DurableExecutionArn=short_arn)
    assert "Error" not in twin, f"the succeeded twin reported Error {twin.get('Error')!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
