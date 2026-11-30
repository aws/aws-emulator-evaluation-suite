"""checkpoint-durable-execution-subtype-over-32-chars-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "checkpoint-durable-execution-subtype-over-32-chars-rejected"
GROUP = "validation"
SERVICES = ["lambda"]

_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicDurableExecutionRolePolicy"

_SOURCE = """\
from aws_durable_execution_sdk_python import durable_execution, durable_step


@durable_step
def tally(step_context, n):
    return n + 1


@durable_execution
def handler(event, context):
    return {"tally": context.step(tally(41))}
"""


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("flow.py", _SOURCE)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-subtype-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_POLICY)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_POLICY),
                             "NoSuchEntity"))
    return arn


def _create_when_role_assumable(lam, **kwargs):
    """CreateFunction, retrying only the not-yet-assumable role refusal of a fresh role."""
    for attempt in range(8):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 16))  # IAM propagation exposes no condition to poll
    raise AssertionError("the new execution role never became assumable by Lambda")


def _history(lam, arn: str) -> list:
    return lam.get_durable_execution_history(DurableExecutionArn=arn)["Events"]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """CheckpointDurableExecution refuses an update SubType of 33 characters as invalid input,
    while 32 characters pass validation to the checkpoint-token check; history stays unchanged.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role_arn = _execution_role(ctx)
    fn = ctx.unique_name("sim2real-behav-subtype-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_when_role_assumable(
        lam, FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="flow.handler",
        Code={"ZipFile": _package()}, Timeout=30, MemorySize=256, Tags={"sim2real": CHECK},
        DurableConfig={"ExecutionTimeout": 120, "RetentionPeriodInDays": 1},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120}
    )
    version = lam.publish_version(FunctionName=fn)["Version"]
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, Qualifier=version, WaiterConfig={"Delay": 1, "MaxAttempts": 120}
    )

    out = lam.invoke(FunctionName=fn, Qualifier=version, Payload=b"{}")
    body = json.loads(out["Payload"].read())
    assert "FunctionError" not in out, f"the durable execution failed: {body!r}"
    assert body == {"tally": 42}, f"the durable execution returned {body!r}"
    arn = out["DurableExecutionArn"]
    before = _history(lam, arn)
    assert before, "a completed durable execution recorded no history events"

    stale_token = "c3RhbGUtY2hlY2twb2ludA=="

    def _checkpoint(sub_type: str):
        return lam.checkpoint_durable_execution(
            DurableExecutionArn=arn, CheckpointToken=stale_token,
            Updates=[{"Id": "probe-step", "Type": "STEP", "Action": "START", "SubType": sub_type}],
        )

    over = "S" * 33
    refused = _refusal(lambda: _checkpoint(over))
    assert refused == (
        "ValidationException",
        f"1 validation error detected: Value '{over}' at 'updates.1.member.subType' failed to "
        "satisfy constraint: Member must have length less than or equal to 32",
    ), f"a 33-character SubType was answered with {refused!r}"

    at_limit = "S" * 32
    token_refusal = _refusal(lambda: _checkpoint(at_limit))
    assert token_refusal == (
        "InvalidParameterValueException",
        "Invalid checkpoint token",
    ), f"a 32-character SubType with a stale token was answered with {token_refusal!r}"

    after = _history(lam, arn)
    assert after == before, (
        f"the refused checkpoints changed the history from {len(before)} to {len(after)} events"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
