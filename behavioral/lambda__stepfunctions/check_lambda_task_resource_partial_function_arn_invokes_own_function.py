"""lambda-task-resource-partial-function-arn-invokes-own-function."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-task-resource-partial-function-arn-invokes-own-function"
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Task Resource naming the function by an ARN with its Region, account or both left empty is
    accepted, runs the caller's own function and schedules it under the fully qualified ARN.
    """
    iam, lam, sfn = ctx.client("iam"), ctx.client("lambda"), ctx.client("stepfunctions")
    account = ctx.client("sts").get_caller_identity()["Account"]
    scope = f"arn:aws:states:{ctx.region}:{account}"
    fn, fn_arn = _function(ctx, iam, lam, "sim2real-pfr-")
    assert fn_arn == f"arn:aws:lambda:{ctx.region}:{account}:function:{fn}", (
        f"CreateFunction returned an ARN of unexpected shape: {fn_arn!r}")
    # The machines may invoke this one function by its full ARN and nothing else.
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}]}
    role_arn = _role(ctx, iam, ctx.unique_name("sim2real-pfr-"), "states.amazonaws.com", policy)
    arns: list = []
    ctx.on_cleanup(lambda: _await_deleted(ctx, sfn, arns))

    forms = [
        ("full", fn_arn),
        ("no region", f"arn:aws:lambda::{account}:function:{fn}"),
        ("no account", f"arn:aws:lambda:{ctx.region}::function:{fn}"),
        ("neither", f"arn:aws:lambda:::function:{fn}"),
    ]
    for label, ref in forms:
        machine = _machine(ctx, sfn, arns, scope, {"StartAt": "Call", "States": {
            "Call": {"Type": "Task", "Resource": ref, "End": True}}}, role_arn)
        stored = json.loads(sfn.describe_state_machine(stateMachineArn=machine)["definition"])
        assert stored["States"]["Call"]["Resource"] == ref, (
            f"{label}: stored definition rewrote the Resource to {stored['States']['Call']['Resource']!r}")

        ex, d = _run_settled(ctx, sfn, machine, {"word": label})
        assert d["status"] == "SUCCEEDED", (
            f"{label}: execution ended {d['status']!r}: {d.get('error')!r} {d.get('cause')!r}")
        assert json.loads(d["output"]) == {"seen": label, "by": fn}, (
            f"{label}: output was {d['output']!r}, expected the function's own result")
        events = _history(sfn, ex)
        scheduled = [e["lambdaFunctionScheduledEventDetails"] for e in events
                     if e["type"] == "LambdaFunctionScheduled"]
        assert len(scheduled) == 1, f"{label}: {len(scheduled)} LambdaFunctionScheduled events"
        assert scheduled[0]["resource"] == fn_arn, (
            f"{label}: LambdaFunctionScheduled resource was {scheduled[0]['resource']!r}, "
            "expected the fully qualified function ARN")
        types = [e["type"] for e in events]
        assert types == ["ExecutionStarted", "TaskStateEntered", "LambdaFunctionScheduled",
                         "LambdaFunctionStarted", "LambdaFunctionSucceeded", "TaskStateExited",
                         "ExecutionSucceeded"], f"{label}: event types were {types!r}"

    _retire(ctx, sfn, arns)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
