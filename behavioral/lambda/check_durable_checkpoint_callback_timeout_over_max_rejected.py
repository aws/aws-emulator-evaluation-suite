"""durable-checkpoint-callback-timeout-over-max-rejected."""

from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-checkpoint-callback-timeout-over-max-rejected"
GROUP = "durable-execution"
SERVICES = ["lambda"]

_POLICIES = (
    "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
    "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicDurableExecutionRolePolicy",
)

_HANDLER = """
from aws_durable_execution_sdk_python import durable_execution, durable_step


@durable_step
def tally(step_context, word):
    return len(word)


@durable_execution
def handler(event, context):
    return {"letters": context.step(tally(event["word"]))}
"""


def _zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("main.py", _HANDLER)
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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        outcome = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {outcome!r}")


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 120.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent; raise after."""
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


def _make_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-cbto-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for policy in _POLICIES:
        iam.attach_role_policy(RoleName=name, PolicyArn=policy)
        ctx.on_cleanup(_teardown(
            lambda p=policy: iam.detach_role_policy(RoleName=name, PolicyArn=p), "NoSuchEntity"))
    return arn


def _create_function(lam, **kwargs) -> None:
    """CreateFunction, retried while a just-created role is not yet assumable by Lambda."""
    for attempt in range(10):
        try:
            lam.create_function(**kwargs)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("the execution role never became assumable by Lambda")


def _callback_start(seconds: int) -> list[dict]:
    return [{"Id": "sim2real-callback-1", "Type": "CALLBACK", "Action": "START",
             "CallbackOptions": {"TimeoutSeconds": seconds}}]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CheckpointDurableExecution refuses a callback TimeoutSeconds of 100000000 with a range error
    while 99999999 passes the range and meets the token check; the execution history is unchanged.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    role_arn = _make_role(ctx, iam)
    fn = ctx.unique_name("sim2real-cbto-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_function(
        lam, FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="main.handler",
        Code={"ZipFile": _zip_bytes()}, Timeout=30, MemorySize=256, Tags={"sim2real": CHECK},
        DurableConfig={"ExecutionTimeout": 300, "RetentionPeriodInDays": 1},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    version = lam.publish_version(FunctionName=fn)["Version"]
    lam.get_waiter("published_version_active").wait(
        FunctionName=fn, Qualifier=version, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    reply = lam.invoke(FunctionName=fn, Qualifier=version,
                       Payload=json.dumps({"word": "checkpoint"}).encode())
    body = json.loads(reply["Payload"].read())
    assert body == {"letters": 10}, f"the durable handler returned {body!r}"
    execution_arn = reply.get("DurableExecutionArn")
    assert execution_arn, f"Invoke of a durable function carried no DurableExecutionArn: {reply!r}"

    before = lam.get_durable_execution_history(DurableExecutionArn=execution_arn)["Events"]
    kinds = {e["EventType"] for e in before}
    assert {"StepSucceeded", "ExecutionSucceeded"} <= kinds, (
        f"the completed execution's history holds event types {sorted(kinds)!r}"
    )
    token = base64.b64encode(b"sim2real-not-a-current-checkpoint-token").decode()

    over = _refusal(lambda: lam.checkpoint_durable_execution(
        DurableExecutionArn=execution_arn, CheckpointToken=token,
        Updates=_callback_start(100000000)))
    expected_over = (
        "ValidationException",
        "1 validation error detected: Value '100000000' at 'updates.1.member.callbackOptions."
        "timeoutSeconds' failed to satisfy constraint: Member must have value less than or "
        "equal to 99999999",
    )
    assert over == expected_over, (
        f"a callback TimeoutSeconds of 100000000 was answered {over!r}, expected {expected_over!r}"
    )

    at_max = _refusal(lambda: lam.checkpoint_durable_execution(
        DurableExecutionArn=execution_arn, CheckpointToken=token,
        Updates=_callback_start(99999999)))
    expected_at = ("InvalidParameterValueException", "Invalid checkpoint token")
    assert at_max == expected_at, (
        f"a callback TimeoutSeconds of 99999999 was answered {at_max!r}, expected the token "
        f"check's {expected_at!r}"
    )

    after = lam.get_durable_execution_history(DurableExecutionArn=execution_arn)["Events"]
    assert after == before, (
        f"refused checkpoints changed the history from {len(before)} to {len(after)} events"
    )
    callbacks = [e for e in after if e.get("EventType", "").startswith("Callback")]
    assert callbacks == [], f"the history records callback events no checkpoint was allowed: {callbacks!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
