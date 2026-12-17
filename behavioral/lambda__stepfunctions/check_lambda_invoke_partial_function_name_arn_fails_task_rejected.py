"""lambda-invoke-partial-function-name-arn-fails-task-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-invoke-partial-function-name-arn-fails-task-rejected"
GROUP = "lambda-task"
SERVICES = ["lambda", "stepfunctions"]

_CODE = (
    "def handler(event, context):\n"
    "    return {'seen': event.get('word'), 'by': context.function_name}\n"
)


def _gone(fn, *codes):
    """A cleanup running ``fn`` that returns only on the resource's own not-found codes."""
    def run() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise
    return run


def _budget(ctx, floor_s: float = 30.0, reserve_s: float = 20.0) -> float:
    left = ctx.time_left()
    return max(floor_s, (left if left is not None else 240.0) - reserve_s)


def _role(ctx, iam, name, service, policy):
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if policy:
        iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
        ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"),
                             "NoSuchEntity"))
    return arn


def _await_deleted(ctx, sfn, arns):
    """Poll every machine in ``arns`` until it reads absent, so its role outlives it."""
    deadline = time.monotonic() + _budget(ctx, floor_s=20.0, reserve_s=10.0)
    pending = list(arns)
    while pending:
        still = []
        for arn in pending:
            try:
                sfn.describe_state_machine(stateMachineArn=arn)
                still.append(arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                    raise
        pending = still
        if pending:
            if time.monotonic() > deadline:
                raise AssertionError(f"{len(pending)} state machine(s) still present after delete")
            time.sleep(1)


def _machine(ctx, sfn, arns, scope, definition, role_arn, kind="STANDARD"):
    """CreateStateMachine, retrying only while the new role is not yet assumable."""
    name = ctx.unique_name("sim2real-sm-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn, type=kind,
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "AccessDeniedException" and attempt < 9:
                time.sleep(min(2 ** attempt, 8))
                continue
            raise
        ctx.on_cleanup(_gone(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                             "StateMachineDoesNotExist"))
        arns.append(arn)
        assert arn == f"{scope}:stateMachine:{name}", f"CreateStateMachine returned ARN {arn!r}"
        return arn
    raise AssertionError("unreachable")


def _terminal(ctx, sfn, execution_arn):
    deadline = time.monotonic() + _budget(ctx)
    while True:
        d = sfn.describe_execution(executionArn=execution_arn)
        if d["status"] != "RUNNING":
            return d
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at the deadline: {d['status']!r}")
        time.sleep(2)


def _history(sfn, execution_arn):
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    return [e for p in pages for e in p["events"]]


def _run_settled(ctx, sfn, machine_arn, payload):
    """Start an execution; restart while the brand-new role cannot yet be assumed by the service."""
    for attempt in range(10):
        start = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps(payload))
        d = _terminal(ctx, sfn, start["executionArn"])
        if "not authorized to assume the provided role" in (d.get("cause") or "") and attempt < 9:
            time.sleep(min(2 ** attempt, 8))
            continue
        return start["executionArn"], d
    raise AssertionError("unreachable")


def _retire(ctx, sfn, arns):
    """Delete every machine and wait until each reads StateMachineDoesNotExist."""
    for arn in arns:
        sfn.delete_state_machine(stateMachineArn=arn)
    _await_deleted(ctx, sfn, arns)


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _CODE)
    return buf.getvalue()


def _function(ctx, iam, lam, prefix):
    """A function whose role carries no policy, so it writes no log group."""
    name = ctx.unique_name(prefix)
    role = _role(ctx, iam, ctx.unique_name(prefix), "lambda.amazonaws.com", None)
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role, Handler="index.handler",
                Code={"ZipFile": _zip()}, Timeout=10, Tags={"sim2real": CHECK})["FunctionArn"]
            break
        except ClientError as exc:
            # A brand-new role is refused until Lambda can assume it.
            if exc.response["Error"]["Code"] == "InvalidParameterValueException" and attempt < 9:
                time.sleep(min(2 ** attempt, 8))
                continue
            raise
    ctx.on_cleanup(_gone(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn

_INVOKE = "arn:aws:states:::lambda:invoke"


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A lambda:invoke Task whose FunctionName is an ARN with an empty Region or account is accepted at
    creation but fails at run time with Lambda.AWSLambdaException; the full ARN invokes the function.
    """
    iam, lam, sfn = ctx.client("iam"), ctx.client("lambda"), ctx.client("stepfunctions")
    account = ctx.client("sts").get_caller_identity()["Account"]
    scope = f"arn:aws:states:{ctx.region}:{account}"
    fn, fn_arn = _function(ctx, iam, lam, "sim2real-pfi-")
    assert fn_arn == f"arn:aws:lambda:{ctx.region}:{account}:function:{fn}", (
        f"CreateFunction returned an ARN of unexpected shape: {fn_arn!r}")
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}]}
    role_arn = _role(ctx, iam, ctx.unique_name("sim2real-pfi-"), "states.amazonaws.com", policy)
    arns: list = []
    ctx.on_cleanup(lambda: _await_deleted(ctx, sfn, arns))

    def machine(ref):
        return _machine(ctx, sfn, arns, scope, {"StartAt": "Call", "States": {"Call": {
            "Type": "Task", "Resource": _INVOKE, "End": True,
            "Parameters": {"FunctionName": ref, "Payload": {"word": "hi"}}}}}, role_arn)

    # The legal neighbour: the full ARN invokes the function and returns its payload.
    ex, ok = _run_settled(ctx, sfn, machine(fn_arn), {})
    assert ok["status"] == "SUCCEEDED", f"full-ARN invoke ended {ok['status']!r}: {ok.get('cause')!r}"
    result = json.loads(ok["output"])
    assert (result["StatusCode"], result["Payload"]) == (200, {"seen": "hi", "by": fn}), (
        f"full-ARN invoke returned {result.get('StatusCode')!r} {result.get('Payload')!r}")

    partials = [
        ("no region", f"arn:aws:lambda::{account}:function:{fn}"),
        ("no account", f"arn:aws:lambda:{ctx.region}::function:{fn}"),
        ("neither", f"arn:aws:lambda:::function:{fn}"),
    ]
    for label, ref in partials:
        ex, d = _run_settled(ctx, sfn, machine(ref), {})
        assert (d["status"], d.get("error")) == ("FAILED", "Lambda.AWSLambdaException"), (
            f"{label}: execution ended {d['status']!r} with error {d.get('error')!r}")
        cause = re.compile(
            r"1 validation error detected: Value '" + re.escape(ref) + r"' at 'functionName' failed "
            r"to satisfy constraint: Member must satisfy regular expression pattern: .+ "
            r"\(Service: AWSLambda; Status Code: 400; Error Code: ValidationException; "
            r"Request ID: [0-9a-f-]{36}; Proxy: null\)")
        assert cause.fullmatch(d.get("cause") or ""), f"{label}: cause was {d.get('cause')!r}"
        events = _history(sfn, ex)
        types = [e["type"] for e in events]
        assert types == ["ExecutionStarted", "TaskStateEntered", "TaskScheduled", "TaskStarted",
                         "TaskFailed", "ExecutionFailed"], f"{label}: event types were {types!r}"
        sched = next(e["taskScheduledEventDetails"] for e in events if e["type"] == "TaskScheduled")
        assert json.loads(sched["parameters"])["FunctionName"] == ref, (
            f"{label}: TaskScheduled FunctionName was rewritten: {sched['parameters']!r}")
        failed = next(e["taskFailedEventDetails"] for e in events if e["type"] == "TaskFailed")
        assert (failed["resourceType"], failed["resource"], failed["error"]) == (
            "lambda", "invoke", "Lambda.AWSLambdaException"), f"{label}: TaskFailed was {failed!r}"

    _retire(ctx, sfn, arns)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
