"""checkpoint-durable-execution-update-parent-id-pattern-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "checkpoint-durable-execution-update-parent-id-pattern-rejected"
GROUP = "validation"
SERVICES = ["lambda"]

_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step


@durable_step
def double(step_context, value):
    return value * 2


@durable_execution
def handler(event, context: DurableContext):
    return {"doubled": context.step(double(event["value"]))}
'''
_ASSUME_ROLE = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}
_EXECUTION_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicDurableExecutionRolePolicy"
_NOT_YET_ASSUMABLE = "The role defined for the function cannot be assumed by Lambda."
# Base64-shaped, so it satisfies the token pattern, but never handed out for any execution.
_UNISSUED = "dW5pc3N1ZWQtdG9rZW4="


def _teardown(undo, *not_found: str):
    """Cleanup that raises on any failure except the resource's own not-found codes."""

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


def _zip_source() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("doubler.py", _SOURCE)
    return out.getvalue()


def _denial(call) -> tuple[str, str]:
    """The (code, message) pair ``call`` fails with; success is itself a failure."""
    try:
        value = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted although a refusal was expected: {value!r}")


def _events(lam, arn: str) -> list[tuple]:
    seen: list[tuple] = []
    args = {"DurableExecutionArn": arn}
    for _ in range(20):
        page = lam.get_durable_execution_history(**args)
        seen.extend((e.get("EventId"), e.get("EventType"), e.get("Id")) for e in page["Events"])
        marker = page.get("NextMarker")
        if not marker:
            return seen
        args["Marker"] = marker
    raise AssertionError("execution history kept paging past 20 pages")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """CheckpointDurableExecution refuses an update whose ParentId breaks the operation-id pattern
    ahead of any token check, and an update with a conforming ParentId is judged on its token.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-ckpt-par-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_ASSUME_ROLE),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_EXECUTION_POLICY)
    ctx.on_cleanup(
        _teardown(lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_EXECUTION_POLICY), "NoSuchEntity")
    )

    fn = ctx.unique_name("sim2real-ckpt-par-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    made = None
    for attempt in range(10):
        try:
            made = lam.create_function(
                FunctionName=fn,
                Runtime="python3.13",
                Role=role_arn,
                Handler="doubler.handler",
                Code={"ZipFile": _zip_source()},
                Timeout=30,
                Publish=True,
                DurableConfig={"ExecutionTimeout": 120, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or err.get("Message") != _NOT_YET_ASSUMABLE:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    assert made is not None, "CreateFunction did not return a function"
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    version = made["Version"]
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, Qualifier=version, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    answer = lam.invoke(FunctionName=fn, Qualifier=version, Payload=json.dumps({"value": 21}).encode())
    body = json.loads(answer["Payload"].read())
    assert body == {"doubled": 42}, f"the durable invocation returned {body!r}, expected {{'doubled': 42}}"
    execution = answer["DurableExecutionArn"]

    state = None
    for attempt in range(15):
        state = lam.get_durable_execution(DurableExecutionArn=execution)["Status"]
        if state == "SUCCEEDED":
            break
        time.sleep(min(2 ** attempt, 8))
    assert state == "SUCCEEDED", f"the durable execution finished {state!r}, expected 'SUCCEEDED'"
    history_before = _events(lam, execution)

    def nested_update(parent: str):
        return lambda: lam.checkpoint_durable_execution(
            DurableExecutionArn=execution,
            CheckpointToken=_UNISSUED,
            Updates=[{"Id": "child-op", "ParentId": parent, "Type": "STEP", "Action": "START"}],
        )

    refused = _denial(nested_update("parent op"))
    expected = (
        "ValidationException",
        "1 validation error detected: Value 'parent op' at 'updates.1.member.parentId' failed to "
        "satisfy constraint: Member must satisfy regular expression pattern: [a-zA-Z0-9-_]+",
    )
    assert refused == expected, f"a ParentId with a space was answered {refused!r}, expected {expected!r}"

    neighbour = _denial(nested_update("parent-op_2"))
    expected_neighbour = ("InvalidParameterValueException", "Invalid checkpoint token")
    assert neighbour == expected_neighbour, (
        f"a conforming ParentId was answered {neighbour!r}, expected {expected_neighbour!r}"
    )

    history_after = _events(lam, execution)
    assert history_after == history_before, (
        f"refused checkpoints changed the execution history: {history_before!r} -> {history_after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
