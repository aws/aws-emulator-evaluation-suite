"""checkpoint-durable-execution-chained-invoke-function-name-over-256-rejected."""

from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "checkpoint-durable-execution-chained-invoke-function-name-over-256-rejected"
GROUP = "durable-executions"
SERVICES = ["lambda"]

_NAME_MAX = 256

# One durable step, so the finished execution has a history to compare.
_HANDLER = """
from aws_durable_execution_sdk_python import durable_execution, durable_step


@durable_step
def square(step_context, n):
    return n * n


@durable_execution
def handler(event, context):
    return {"squared": context.step(square(event["n"]))}
"""

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_POLICIES = (
    "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
    "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicDurableExecutionRolePolicy",
)


def _zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _HANDLER)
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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 120.0) -> None:
    """Delete ``name`` until ``reads`` consecutive reads find it absent; raise past the budget."""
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the checkpoint was expected to be refused but returned {result!r}")


def _durable_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ckpt-chain-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for policy in _POLICIES:
        iam.attach_role_policy(RoleName=name, PolicyArn=policy)
        ctx.on_cleanup(_teardown(
            lambda p=policy: iam.detach_role_policy(RoleName=name, PolicyArn=p), "NoSuchEntity"))
    return arn


def _durable_function(ctx, lam, fn: str, role_arn: str) -> None:
    """Create the durable function; only the refusal a not-yet-assumable role causes is retried."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="main.handler",
                Code={"ZipFile": _zip_bytes()}, Timeout=30, MemorySize=256,
                DurableConfig={"ExecutionTimeout": 120, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """CheckpointDurableExecution refuses a chained-invoke FunctionName over 256 characters at
    validation, while one of 256 passes it and reaches the token check; the history is unchanged.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role_arn = _durable_role(ctx)
    fn = ctx.unique_name("sim2real-ckpt-chain-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _durable_function(ctx, lam, fn, role_arn)
    version = lam.publish_version(FunctionName=fn)["Version"]

    out = lam.invoke(FunctionName=fn, Qualifier=version, Payload=json.dumps({"n": 9}).encode())
    body = json.loads(out["Payload"].read())
    assert out["StatusCode"] == 200 and body == {"squared": 81}, (
        f"the durable invoke answered {out['StatusCode']!r} with {body!r}, expected squared 81"
    )
    execution = out["DurableExecutionArn"]
    history = lam.get_durable_execution_history(DurableExecutionArn=execution)["Events"]
    assert history, "a finished durable execution recorded no history events"

    token = base64.b64encode(b"sim2real-not-a-live-checkpoint-token").decode("ascii")

    def checkpoint(target: str):
        return lam.checkpoint_durable_execution(
            DurableExecutionArn=execution, CheckpointToken=token,
            Updates=[{
                "Id": "chain-one", "Type": "CHAINED_INVOKE", "Action": "START",
                "ChainedInvokeOptions": {"FunctionName": target},
            }],
        )

    too_long = "c" * (_NAME_MAX + 1)
    got = _refusal(lambda: checkpoint(too_long))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at "
        "'updates.1.member.chainedInvokeOptions.functionName' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_NAME_MAX}",
    )
    assert got == expected, f"a {_NAME_MAX + 1}-character chained function name answered {got!r}"

    neighbour = _refusal(lambda: checkpoint("c" * _NAME_MAX))
    assert neighbour == ("InvalidParameterValueException", "Invalid checkpoint token"), (
        f"a {_NAME_MAX}-character chained function name should pass validation and meet the "
        f"token check, got {neighbour!r}"
    )

    after = lam.get_durable_execution_history(DurableExecutionArn=execution)["Events"]
    assert after == history, (
        f"refused checkpoints changed the history: {len(history)} events before, {len(after)} after"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
