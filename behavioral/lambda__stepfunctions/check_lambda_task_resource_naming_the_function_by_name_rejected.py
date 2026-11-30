"""lambda-task-resource-naming-the-function-by-name-rejected."""
from __future__ import annotations

import io
import json
import random
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-task-resource-naming-the-function-by-name-rejected"
GROUP = "negative-classes"
SERVICES = ["lambda", "stepfunctions"]

_HANDLER = """
def handler(event, context):
    return {"sum": event["a"] + event["b"], "seen": sorted(event)}
"""
_TAG_VALUE = "lambda-task-resource-by-name"
_ROLE_ATTEMPTS = 10


def _gone_ok(undo, *missing: str):
    """Cleanup that treats only ``missing`` codes as already deleted and raises on anything else."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _drain_log_group(logs, group: str, *, quiet_reads: int = 3, pause_s: float = 2.0,
                     limit_s: float = 40.0) -> None:
    """Delete ``group`` until it stays absent for ``quiet_reads`` reads; raise if it keeps coming back."""
    stop = time.monotonic() + limit_s
    quiet = 0
    while quiet < quiet_reads:
        found = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in found):
            quiet = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            quiet += 1
        if quiet < quiet_reads:
            if time.monotonic() > stop:
                raise AssertionError(f"log group {group!r} still reappearing after {limit_s}s")
            time.sleep(pause_s)


def _refusal(fn, on_accept=None) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds fails the check,
    after ``on_accept`` registers the cleanup of whatever the accepted call created.
    """
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    if on_accept is not None:
        on_accept(answer)
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _role(ctx, iam, principal: str, statements: list) -> tuple[str, str]:
    """A tagged role trusted by ``principal``; an inline policy only when ``statements`` is non-empty."""
    name = ctx.unique_name("sim2real-xsvc-role-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": _TAG_VALUE}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="task-access", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": statements}))
        ctx.on_cleanup(_gone_ok(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="task-access"),
            "NoSuchEntity"))
    return name, arn


def _package() -> bytes:
    """The handler source zipped in memory as ``app.py``."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("app.py", _HANDLER)
    return out.getvalue()


def _function(ctx, lam, name: str, role_arn: str) -> str:
    """Create the function, waiting out a fresh role Lambda cannot assume yet; returns its ARN."""
    ctx.on_cleanup(lambda: _drain_log_group(ctx.client("logs"), f"/aws/lambda/{name}"))
    pause = 2.0
    for attempt in range(_ROLE_ATTEMPTS):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _package()}, Timeout=10, MemorySize=128,
                Tags={"sim2real": _TAG_VALUE})["FunctionArn"]
            break
        except ClientError as exc:
            # A just-created execution role is refused until IAM has propagated it.
            if (exc.response["Error"]["Code"] != "InvalidParameterValueException"
                    or attempt == _ROLE_ATTEMPTS - 1):
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    ctx.on_cleanup(_gone_ok(lambda: lam.delete_function(FunctionName=name),
                            "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _definition(resource: str) -> str:
    return json.dumps({"StartAt": "Add", "States": {
        "Add": {"Type": "Task", "Resource": resource, "End": True}}})


def _create_machine(ctx, sfn, name: str, definition: str, role_arn: str) -> str:
    """Create the state machine, retrying only while Step Functions cannot yet assume the role."""
    pause = 2.0
    for attempt in range(_ROLE_ATTEMPTS):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn,
                tags=[{"key": "sim2real", "value": _TAG_VALUE}])["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == _ROLE_ATTEMPTS - 1:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    ctx.on_cleanup(_gone_ok(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                            "StateMachineDoesNotExist"))
    return arn


def _run_to_end(sfn, machine_arn: str, payload: dict) -> dict:
    """Start one execution and poll it to a terminal status."""
    execution = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps(payload))
    stop = time.monotonic() + 120
    while True:
        seen = sfn.describe_execution(executionArn=execution["executionArn"])
        if seen["status"] != "RUNNING":
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"execution still RUNNING after 120s: {seen['status']!r}")
        time.sleep(3)


def _machine_names(sfn) -> set:
    return {m["name"] for page in sfn.get_paginator("list_state_machines").paginate()
            for m in page["stateMachines"]}


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A Lambda Task whose Resource is the function's bare name is refused at create and update,
    while the same function named by its ARN creates a machine whose execution invokes it.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    sfn = ctx.client("stepfunctions")
    fn_name = ctx.unique_name("sim2real-xsvc-fn-")
    fn_arn_expected = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"

    _, sfn_role = _role(ctx, iam, "states.amazonaws.com", [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn_expected}])
    _, fn_role = _role(ctx, iam, "lambda.amazonaws.com", [])
    fn_arn = _function(ctx, lam, fn_name, fn_role)
    assert fn_arn == fn_arn_expected, f"function ARN {fn_arn!r} differs from the expected form"

    refused_name = ctx.unique_name("sim2real-xsvc-sm-")
    code, message = _refusal(lambda: sfn.create_state_machine(
        name=refused_name, definition=_definition(fn_name), roleArn=sfn_role,
        tags=[{"key": "sim2real", "value": _TAG_VALUE}]),
        on_accept=lambda made: ctx.on_cleanup(_gone_ok(
            lambda: sfn.delete_state_machine(stateMachineArn=made["stateMachineArn"]),
            "StateMachineDoesNotExist")))
    expected_message = ("Invalid State Machine Definition: 'SCHEMA_VALIDATION_FAILED: Value is not "
                        "a valid resource ARN at /States/Add/Resource'")
    assert (code, message) == ("InvalidDefinition", expected_message), (
        f"a function name as Resource should be InvalidDefinition {expected_message!r}; "
        f"got {code!r} {message!r}")
    assert refused_name not in _machine_names(sfn), "the refused definition still created a machine"

    machine_name = ctx.unique_name("sim2real-xsvc-sm-")
    machine_arn = _create_machine(ctx, sfn, machine_name, _definition(fn_arn), sfn_role)
    rng = random.Random(fn_name)
    a, b = rng.randint(1, 10_000), rng.randint(1, 10_000)
    first = _run_to_end(sfn, machine_arn, {"a": a, "b": b})
    assert first["status"] == "SUCCEEDED", f"the ARN-named Task did not succeed: {first['status']!r}"
    assert json.loads(first["output"]) == {"sum": a + b, "seen": ["a", "b"]}, (
        f"the execution output is not the function's result for {a}+{b}: {first['output']!r}")

    code, message = _refusal(lambda: sfn.update_state_machine(
        stateMachineArn=machine_arn, definition=_definition(fn_name)))
    assert (code, message) == ("InvalidDefinition", expected_message), (
        f"updating to a function name as Resource should be InvalidDefinition "
        f"{expected_message!r}; got {code!r} {message!r}")
    kept = json.loads(sfn.describe_state_machine(stateMachineArn=machine_arn)["definition"])
    assert kept["States"]["Add"]["Resource"] == fn_arn, (
        f"the refused update changed the Task Resource: {kept['States']['Add']['Resource']!r}")

    c, d = rng.randint(1, 10_000), rng.randint(1, 10_000)
    second = _run_to_end(sfn, machine_arn, {"a": c, "b": d})
    assert second["status"] == "SUCCEEDED", f"after the refused update: {second['status']!r}"
    assert json.loads(second["output"]) == {"sum": c + d, "seen": ["a", "b"]}, (
        f"after the refused update the output is not {c}+{d}: {second['output']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
