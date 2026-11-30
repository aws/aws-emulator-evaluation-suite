"""checkpoint-durable-execution-unknown-operation-type-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "checkpoint-durable-execution-unknown-operation-type-rejected"
GROUP = "validation"
SERVICES = ["lambda"]

# The checkpoint token reaches only the running function, so the function sends the refused
# checkpoint itself and then lets the durable runtime record an ordinary STEP with the same token.
_SOURCE = '''
import boto3
from botocore.exceptions import ClientError
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step

_client = boto3.client("lambda")
_seen = {}


def _send_unknown_type(event):
    try:
        _client.checkpoint_durable_execution(
            DurableExecutionArn=event["DurableExecutionArn"],
            CheckpointToken=event["CheckpointToken"],
            Updates=[{"Id": "probe-op", "Type": "TIMER", "Action": "START"}],
        )
    except ClientError as exc:
        return {"code": exc.response["Error"]["Code"],
                "message": exc.response["Error"].get("Message", "")}
    return {"accepted": True}


@durable_step
def keep(step_context, value):
    return value


@durable_execution
def _run(event, context: DurableContext):
    return {"refusal": context.step(keep(_seen["refusal"]))}


def handler(event, context):
    _seen["refusal"] = _send_unknown_type(event)
    return _run(event, context)
'''

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_POLICIES = (
    "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
    "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicDurableExecutionRolePolicy",
)
_TERMINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED"}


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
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


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _own_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-cktype-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for policy in _POLICIES:
        iam.attach_role_policy(RoleName=name, PolicyArn=policy)
        ctx.on_cleanup(_teardown(
            lambda p=policy: iam.detach_role_policy(RoleName=name, PolicyArn=p), "NoSuchEntity"))
    return arn


def _create_with_role_retry(lam, **kwargs) -> dict:
    """CreateFunction, retried while a just-created role is not yet assumable by Lambda."""
    delay = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = (err["Code"] == "InvalidParameterValueException"
                           and "cannot be assumed" in err.get("Message", ""))
            if not propagating or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _finished(lam, arn: str, budget_s: float = 180.0) -> dict:
    """GetDurableExecution once the execution reaches a terminal status."""
    deadline = time.monotonic() + budget_s
    last = None
    while time.monotonic() < deadline:
        try:
            last = lam.get_durable_execution(DurableExecutionArn=arn, IncludeExecutionData=True)
        except ClientError as exc:
            # The execution can be listed a moment before it can be read by ARN.
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        else:
            if last["Status"] in _TERMINAL:
                return last
        time.sleep(3)
    raise AssertionError(f"execution not terminal after {budget_s}s; last status "
                         f"{last and last['Status']!r}")


def _history(lam, arn: str) -> list:
    events, marker = [], None
    while True:
        kwargs = {"DurableExecutionArn": arn}
        if marker:
            kwargs["Marker"] = marker
        page = lam.get_durable_execution_history(**kwargs)
        events.extend(page.get("Events", []))
        marker = page.get("NextMarker")
        if not marker:
            return events


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """CheckpointDurableExecution refuses an update whose Type is outside the operation types and
    records nothing, while a STEP checkpoint sent with the same token is accepted and completes.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role = _own_role(ctx)
    fn = ctx.unique_name("sim2real-cktype-")

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_with_role_retry(
        lam, FunctionName=fn, Runtime="python3.13", Role=role, Handler="app.handler",
        Code={"ZipFile": _zip()}, Timeout=30, Tags={"sim2real": CHECK},
        DurableConfig={"ExecutionTimeout": 120, "RetentionPeriodInDays": 1})
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
        WaiterConfig={"Delay": 1, "MaxAttempts": 120})

    started = lam.invoke(FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
                         Payload=b"{}", DurableExecutionName=ctx.unique_name("sim2real-ck-"))
    assert started["StatusCode"] == 202, f"durable start answered {started['StatusCode']!r}"
    arn = started["DurableExecutionArn"]

    done = _finished(lam, arn)
    assert done["Status"] == "SUCCEEDED", (
        f"execution ended {done['Status']!r} with error {done.get('Error')!r}")
    refusal = json.loads(done["Result"])["refusal"]
    expected = {
        "code": "ValidationException",
        "message": ("1 validation error detected: Value 'TIMER' at 'updates.1.member.type' "
                    "failed to satisfy constraint: Member must satisfy enum value set: "
                    "[DISTRIBUTED_MAP, CALLBACK, STEP, CONTEXT, WAIT, CHAINED_INVOKE, EXECUTION]"),
    }
    assert refusal == expected, f"an update of Type 'TIMER' gave {refusal!r}, expected {expected!r}"

    events = _history(lam, arn)
    probed = [e for e in events if e.get("Id") == "probe-op"]
    assert probed == [], f"the refused update left {len(probed)} history event(s): {probed!r}"
    steps = [e for e in events if e.get("StepSucceededDetails") is not None]
    assert len(steps) == 1, f"expected one succeeded STEP after the refusal, got {len(steps)}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
