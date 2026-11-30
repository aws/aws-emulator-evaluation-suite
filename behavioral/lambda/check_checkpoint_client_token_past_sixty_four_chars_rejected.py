"""checkpoint-client-token-past-sixty-four-chars-rejected."""

from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "checkpoint-client-token-past-sixty-four-chars-rejected"
GROUP = "validation"
SERVICES = ["lambda"]

DURABLE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicDurableExecutionRolePolicy"

WORKFLOW = """\
from aws_durable_execution_sdk_python import durable_execution, durable_step


@durable_step
def double(step_context, n):
    return n * 2


@durable_execution
def handler(event, context):
    return {"doubled": context.step(double(event["n"]))}
"""


def _bundle() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("workflow.py", WORKFLOW)
    return buf.getvalue()


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the checkpoint was expected to be refused but returned {out!r}")


def _tolerate(undo, *codes):
    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return go


def _clear_log_group(logs, group: str) -> None:
    """Delete ``group`` until three consecutive reads miss it; raise if it keeps reappearing."""
    deadline = time.monotonic() + 25
    misses = 0
    while misses < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in groups):
            misses = 0
            _tolerate(lambda: logs.delete_log_group(logGroupName=group),
                      "ResourceNotFoundException")()
        else:
            misses += 1
        if misses < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {group} still reappearing after 25s")
            time.sleep(2)


def _durable_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ckpt-role-")
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_tolerate(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=DURABLE_POLICY)
    ctx.on_cleanup(_tolerate(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=DURABLE_POLICY), "NoSuchEntity"))
    return arn


def _gone(lam, name: str) -> None:
    """Delete the function and wait for a read to miss it, so the role outlives it."""
    _tolerate(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")()
    for attempt in range(10):
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"function {name} still readable after its delete")


def _create(lam, **kw):
    """CreateFunction, retried only while IAM has not made the new role assumable yet."""
    for attempt in range(10):
        try:
            return lam.create_function(**kw)
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] == "InvalidParameterValueException"
                    and "cannot be assumed" in err.get("Message", "") and attempt < 9):
                time.sleep(min(2 ** attempt, 12))
                continue
            raise
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """CheckpointDurableExecution refuses a 65-character ClientToken on length before it reads
    the checkpoint token, a 64-character one reaches the token check, and history is untouched.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role_arn = _durable_role(ctx)
    fn = ctx.unique_name("sim2real-ckpt-fn-")
    ctx.on_cleanup(lambda: _clear_log_group(logs, f"/aws/lambda/{fn}"))
    ctx.on_cleanup(lambda: _gone(lam, fn))
    _create(lam, FunctionName=fn, Runtime="python3.13", Role=role_arn,
            Handler="workflow.handler", Code={"ZipFile": _bundle()}, Timeout=30,
            MemorySize=256, Tags={"sim2real": CHECK},
            DurableConfig={"ExecutionTimeout": 120, "RetentionPeriodInDays": 1})
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    version = lam.publish_version(FunctionName=fn)["Version"]

    out = lam.invoke(FunctionName=fn, Qualifier=version, Payload=json.dumps({"n": 21}).encode())
    body = json.loads(out["Payload"].read())
    assert out["StatusCode"] == 200 and "FunctionError" not in out, (
        f"durable invoke failed: status {out['StatusCode']!r}, body {body!r}")
    assert body == {"doubled": 42}, f"the durable step must double 21, got {body!r}"
    execution = out.get("DurableExecutionArn")
    assert execution, f"a durable invoke must name its execution; response keys {sorted(out)!r}"

    history = lam.get_durable_execution_history(DurableExecutionArn=execution)["Events"]
    assert history, "a completed durable execution must carry history events"

    foreign = base64.b64encode(b"not-issued-by-this-execution").decode()
    long_token = "t" * 65
    got = _refusal(lambda: lam.checkpoint_durable_execution(
        DurableExecutionArn=execution, CheckpointToken=foreign, ClientToken=long_token))
    want = ("ValidationException",
            f"1 validation error detected: Value '{long_token}' at 'clientToken' failed to "
            "satisfy constraint: Member must have length less than or equal to 64")
    assert got == want, f"65-character ClientToken: expected {want!r}, got {got!r}"

    got = _refusal(lambda: lam.checkpoint_durable_execution(
        DurableExecutionArn=execution, CheckpointToken=foreign, ClientToken="t" * 64))
    want = ("InvalidParameterValueException", "Invalid checkpoint token")
    assert got == want, (
        f"a 64-character ClientToken must pass validation and reach the token check: "
        f"expected {want!r}, got {got!r}")

    later = lam.get_durable_execution_history(DurableExecutionArn=execution)["Events"]
    assert later == history, (
        f"refused checkpoints must leave history unchanged: {len(history)} events before, "
        f"{len(later)} after")

    # A durable function's delete finishes in the background; wait here, inside the check's
    # budget, so the role is only removed once the function is gone.
    lam.delete_function(FunctionName=fn)
    gone = None
    deadline = time.monotonic() + 150
    while gone is None and time.monotonic() < deadline:
        try:
            lam.get_function(FunctionName=fn)
        except ClientError as exc:
            gone = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            break
        time.sleep(5)
    want = ("ResourceNotFoundException",
            f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}")
    assert gone == want, f"after its delete the function must read as absent: got {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
