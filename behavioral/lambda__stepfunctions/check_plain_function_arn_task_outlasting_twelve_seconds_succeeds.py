"""plain-function-arn-task-outlasting-twelve-seconds-succeeds."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "plain-function-arn-task-outlasting-twelve-seconds-succeeds"
GROUP = "lambda-task"
SERVICES = ["lambda", "stepfunctions"]

_HANDLER = """\
import time


def handler(event, context):
    time.sleep(12)
    return {"tripled": event["n"] * 3, "slept_s": 12}
"""


def _trust(service: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}],
    })


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _HANDLER)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 30.0) -> None:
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
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _poll(read, done, what: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _delete_machine(sfn, arn: str, budget_s: float) -> None:
    """Delete and wait until the machine reads as gone, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still present {budget_s:.0f}s after its delete")
        time.sleep(2)


def _stop_if_running(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _history(sfn, arn: str) -> list[dict]:
    events = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=arn):
        events.extend(page["events"])
    return events


def _iam_retry(fn, ctx):
    """Retry ``fn`` only while a role just created is not yet usable (IAM propagation)."""
    delay = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            message = exc.response["Error"].get("Message", "")
            propagating = code == "AccessDeniedException" or (
                code == "InvalidParameterValueException" and "assumed" in message
            )
            if not propagating or attempt == 9 or (ctx.time_left() or 900.0) < 90:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _execute(sfn, ctx, sm_arn: str, sm_name: str):
    """Run one execution to its end; start again only while the role's invoke grant propagates."""
    shape = rf"^arn:aws[a-z-]*:states:{ctx.region}:{ctx.account}:execution:{re.escape(sm_name)}:[0-9a-f-]{{36}}$"
    for attempt in range(5):
        arn = sfn.start_execution(stateMachineArn=sm_arn, input=json.dumps({"n": 14}))["executionArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: _stop_if_running(sfn, a), "ExecutionDoesNotExist"))
        assert re.match(shape, arn), f"StartExecution returned {arn!r}"
        final = _poll(
            lambda a=arn: sfn.describe_execution(executionArn=a),
            lambda d: d["status"] != "RUNNING", "execution end", max(60.0, (ctx.time_left() or 900.0) - 90),
        )
        propagating = (
            final["status"] == "FAILED"
            and final.get("error") == "Lambda.AWSLambdaException"
            and "is not authorized to perform: lambda:InvokeFunction" in (final.get("cause") or "")
        )
        if not propagating or attempt == 4 or (ctx.time_left() or 900.0) < 120:
            return arn, final
        time.sleep(5 * (attempt + 1))
    raise AssertionError("unreachable")


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """A Task naming a Lambda function ARN directly, TimeoutSeconds 300, waits out a 12 s function:
    the execution succeeds with the function's return value as output, and the history shows the
    LambdaFunction scheduled, started and succeeded events with no timeout.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    sfn = ctx.client("stepfunctions")
    base = ctx.unique_name("sim2real-xsvc-sfnfn-")
    fn_name = base[:64]
    fn_role = f"{base}-fn"[:64]
    sm_role = f"{base}-sm"[:64]
    tag = [{"Key": "sim2real", "Value": CHECK}]

    # No logging permission is granted, but reap the function's group in case one appears.
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))

    fn_role_arn = iam.create_role(
        RoleName=fn_role, AssumeRolePolicyDocument=_trust("lambda.amazonaws.com"), Tags=tag
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=fn_role), "NoSuchEntity"))
    assert re.match(rf"^arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(fn_role)}$", fn_role_arn), (
        f"CreateRole returned {fn_role_arn!r}"
    )

    sm_role_arn = iam.create_role(
        RoleName=sm_role, AssumeRolePolicyDocument=_trust("states.amazonaws.com"), Tags=tag
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=sm_role), "NoSuchEntity"))
    assert re.match(rf"^arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(sm_role)}$", sm_role_arn), (
        f"CreateRole returned {sm_role_arn!r}"
    )

    partition = fn_role_arn.split(":")[1]
    fn_arn_planned = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    iam.put_role_policy(
        RoleName=sm_role,
        PolicyName="invoke-own-function",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn_planned}],
        }),
    )
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=sm_role, PolicyName="invoke-own-function"),
                  "NoSuchEntity")
    )

    fn = _iam_retry(
        lambda: lam.create_function(
            FunctionName=fn_name, Runtime="python3.12", Role=fn_role_arn, Handler="app.handler",
            Code={"ZipFile": _zip()}, Timeout=35, MemorySize=128, Tags={"sim2real": CHECK},
        ),
        ctx,
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name), "ResourceNotFoundException"))
    fn_arn = fn["FunctionArn"]
    assert fn_arn == fn_arn_planned, f"CreateFunction returned {fn_arn!r}, expected {fn_arn_planned!r}"

    _poll(
        lambda: lam.get_function_configuration(FunctionName=fn_name)["State"],
        lambda s: s == "Active", "function Active", max(30.0, min(120.0, (ctx.time_left() or 900.0) - 150)),
    )

    definition = {
        "StartAt": "Compute",
        "States": {"Compute": {"Type": "Task", "Resource": fn_arn, "TimeoutSeconds": 300, "End": True}},
    }
    sm_arn = _iam_retry(
        lambda: sfn.create_state_machine(
            name=base[:80], definition=json.dumps(definition), roleArn=sm_role_arn,
            tags=[{"key": "sim2real", "value": CHECK}],
        ),
        ctx,
    )["stateMachineArn"]
    ctx.on_cleanup(
        _teardown(lambda: _delete_machine(sfn, sm_arn, 45.0), "StateMachineDoesNotExist")
    )
    assert re.match(
        rf"^arn:aws[a-z-]*:states:{ctx.region}:{ctx.account}:stateMachine:{re.escape(base[:80])}$", sm_arn
    ), f"CreateStateMachine returned {sm_arn!r}"

    exec_arn, final = _execute(sfn, ctx, sm_arn, base[:80])
    expected_output = {"tripled": 42, "slept_s": 12}
    assert final["status"] == "SUCCEEDED", (
        f"execution ended {final['status']!r}: error {final.get('error')!r}, cause {final.get('cause')!r}"
    )
    assert json.loads(final["output"]) == expected_output, (
        f"execution output {final['output']!r}, expected the function's return {expected_output!r}"
    )

    events = _history(sfn, exec_arn)
    types = [e["type"] for e in events]
    expected_types = [
        "ExecutionStarted", "TaskStateEntered", "LambdaFunctionScheduled", "LambdaFunctionStarted",
        "LambdaFunctionSucceeded", "TaskStateExited", "ExecutionSucceeded",
    ]
    assert types == expected_types, f"history event types in order were {types!r}"
    scheduled = next(e for e in events if e["type"] == "LambdaFunctionScheduled")
    details = scheduled["lambdaFunctionScheduledEventDetails"]
    assert details["resource"] == fn_arn, f"scheduled resource {details['resource']!r}, expected {fn_arn!r}"
    assert details["timeoutInSeconds"] == 300, f"scheduled timeout {details.get('timeoutInSeconds')!r}"
    assert json.loads(details["input"]) == {"n": 14}, f"scheduled input {details.get('input')!r}"
    succeeded = next(e for e in events if e["type"] == "LambdaFunctionSucceeded")
    out = json.loads(succeeded["lambdaFunctionSucceededEventDetails"]["output"])
    assert out == expected_output, f"LambdaFunctionSucceeded output {out!r}"

    _delete_machine(sfn, sm_arn, max(60.0, (ctx.time_left() or 900.0) - 50))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
