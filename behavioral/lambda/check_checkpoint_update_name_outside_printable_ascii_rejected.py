"""checkpoint-update-name-outside-printable-ascii-rejected."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "checkpoint-update-name-outside-printable-ascii-rejected"
GROUP = "validation"
SERVICES = ["lambda"]

_WORKFLOW = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step


@durable_step
def add_one(step_context, value):
    return value + 1


@durable_execution
def handler(event, context: DurableContext):
    return {"after": context.step(add_one(event["start"]))}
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
_PATTERN = "[\\x20-\\x7E]+"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises naming its result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _bundle() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("workflow.py", _WORKFLOW)
    return buf.getvalue()


def _durable_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-ckname-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_TRUST,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for policy in _POLICIES:
        iam.attach_role_policy(RoleName=name, PolicyArn=policy)
        ctx.on_cleanup(_teardown(
            lambda p=policy: iam.detach_role_policy(RoleName=name, PolicyArn=p), "NoSuchEntity"))
    return arn


def _create(lam, **kwargs) -> dict:
    """CreateFunction, retried with backoff only while the new role is not yet assumable."""
    pause = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if not (err["Code"] == "InvalidParameterValueException"
                    and "cannot be assumed" in err.get("Message", "")) or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)
    raise AssertionError("unreachable")


def _finished(lam, arn: str, budget_s: float = 150.0) -> dict:
    """GetDurableExecution once the execution leaves RUNNING; a fresh ARN may read not-found first."""
    deadline = time.monotonic() + budget_s
    last = None
    while time.monotonic() < deadline:
        try:
            last = lam.get_durable_execution(DurableExecutionArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        else:
            if last["Status"] != "RUNNING":
                return last
        time.sleep(3)
    raise AssertionError(f"durable execution still not finished after {budget_s}s: {last!r}")


def _history(lam, arn: str) -> list:
    events, marker = [], None
    while True:
        page = lam.get_durable_execution_history(
            DurableExecutionArn=arn, **({"Marker": marker} if marker else {}))
        events.extend(page.get("Events", []))
        marker = page.get("NextMarker")
        if not marker:
            return events


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """CheckpointDurableExecution validates Updates[].Name as printable ASCII: a tab in the name
    is refused by its pattern before the token is read; a printable name reaches the token check.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role = _durable_role(ctx)

    fn = ctx.unique_name("sim2real-behav-ckname-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create(lam, FunctionName=fn, Runtime="python3.13", Handler="workflow.handler", Role=role,
            Code={"ZipFile": _bundle()}, Timeout=30,
            DurableConfig={"ExecutionTimeout": 120, "RetentionPeriodInDays": 1},
            Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 90})

    started = lam.invoke(FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
                         DurableExecutionName=ctx.unique_name("ckname-"),
                         Payload=json.dumps({"start": 41}).encode())
    assert started["StatusCode"] == 202, f"async start answered {started['StatusCode']!r}"
    arn = started["DurableExecutionArn"]
    done = _finished(lam, arn)
    assert done["Status"] == "SUCCEEDED", f"execution ended {done['Status']!r}"
    assert json.loads(done["Result"]) == {"after": 42}, f"execution result {done['Result']!r}"
    before = _history(lam, arn)

    token = base64.b64encode(b"not-a-token-lambda-issued").decode()

    def checkpoint(name: str):
        update = {"Id": "probe-op-1", "Type": "STEP", "Action": "START", "Name": name}
        return lambda: lam.checkpoint_durable_execution(
            DurableExecutionArn=arn, CheckpointToken=token, Updates=[update])

    neighbour = _refusal(checkpoint("validate order ~1"))
    assert neighbour == ("InvalidParameterValueException", "Invalid checkpoint token"), (
        f"a printable name should pass validation and stop at the token: {neighbour!r}"
    )

    bad = "validate\torder"
    got = _refusal(checkpoint(bad))
    want = ("ValidationException",
            f"1 validation error detected: Value '{bad}' at 'updates.1.member.name' failed to "
            f"satisfy constraint: Member must satisfy regular expression pattern: {_PATTERN}")
    assert got == want, f"tab in Updates[].Name: expected {want!r}, got {got!r}"

    after = _history(lam, arn)
    assert after == before, (
        f"refused checkpoints changed the history: {len(before)} events before, {len(after)} after"
    )
    final = lam.get_durable_execution(DurableExecutionArn=arn)
    assert final["Status"] == "SUCCEEDED", f"status moved to {final['Status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
