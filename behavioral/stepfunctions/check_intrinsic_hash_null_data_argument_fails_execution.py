"""intrinsic-hash-null-data-argument-fails-execution."""
from __future__ import annotations

import hashlib
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-hash-null-data-argument-fails-execution"
GROUP = "intrinsic_functions"
SERVICES = ["stepfunctions"]

_DONE = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")
_MARK = [{"key": "sim2real", "value": "intrinsic-hash-type"}]


def _wait_budget(ctx, floor_s: float = 20.0) -> float:
    """Seconds a single poll may spend: what the runner leaves, less a teardown margin."""
    left = ctx.time_left()
    return floor_s if left is None else max(floor_s, left - 60.0)


def _guarded(undo, *gone: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _execution_role(ctx) -> str:
    """A role Step Functions may assume; Pass states call nothing, so it carries no policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-hashtype-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "states.amazonaws.com"}}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "intrinsic-hash-type"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _drop_machine(sfn, arn: str, budget_s: float) -> None:
    """Delete the machine and wait until it is gone, so its role outlives it."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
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


def _shaped(ctx, arn: str, tail: str) -> None:
    """Assert a Step Functions ARN sits in this run's Region and account and ends in ``tail``."""
    pattern = rf"arn:aws[a-z-]*:states:{re.escape(ctx.region)}:{ctx.account}:{re.escape(tail)}"
    assert re.fullmatch(pattern, arn), f"ARN {arn!r} does not match {pattern!r}"


def _machine(ctx, sfn, definition: dict, role_arn: str) -> str:
    """Create a STANDARD machine, retrying only while the new role's trust propagates."""
    name = ctx.unique_name("sim2real-hashtype-sm-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=_MARK,
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
            continue
        ctx.on_cleanup(lambda a=arn: _drop_machine(sfn, a, 40.0))
        _shaped(ctx, arn, f"stateMachine:{name}")
        return arn
    raise AssertionError("unreachable")


def _execute(ctx, sfn, machine_arn: str, document: dict) -> dict:
    """Start one execution and return DescribeExecution once it reaches a terminal status."""
    run_name = ctx.unique_name("sim2real-run-")
    run_arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=run_name, input=json.dumps(document),
    )["executionArn"]

    def stop_if_live(a=run_arn) -> None:
        if sfn.describe_execution(executionArn=a)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=a)

    ctx.on_cleanup(_guarded(stop_if_live, "ExecutionDoesNotExist"))
    _shaped(ctx, run_arn, f"execution:{machine_arn.rsplit(':', 1)[1]}:{run_name}")
    budget = _wait_budget(ctx)
    deadline = time.monotonic() + budget
    while True:
        seen = sfn.describe_execution(executionArn=run_arn)
        if seen["status"] in _DONE:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {seen['status']!r} after {budget:.0f}s")
        time.sleep(1)


def _event_log(sfn, run_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=run_arn)
    return [event for page in pages for event in page["events"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.Hash digests the text of a string, number or boolean data argument (the string "42"
    and the number 42 both as 42), but a null data argument fails the execution with
    States.Runtime naming the call, before the state exits.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    call = "States.Hash($.payload, 'SHA-256')"
    definition = {
        "Comment": "digest the payload field",
        "StartAt": "Digest",
        "States": {
            "Digest": {"Type": "Pass", "Parameters": {"digest.$": call}, "Next": "After"},
            "After": {"Type": "Pass", "End": True},
        },
    }
    machine_arn = _machine(ctx, sfn, definition, _execution_role(ctx))

    for value, text in (("42", "42"), (42, "42"), (True, "true")):
        ok = _execute(ctx, sfn, machine_arn, {"payload": value})
        assert ok["status"] == "SUCCEEDED", (
            f"hashing {value!r} should succeed, got {ok['status']!r} "
            f"error={ok.get('error')!r} cause={ok.get('cause')!r}"
        )
        expected = hashlib.sha256(text.encode()).hexdigest()
        got = json.loads(ok["output"])
        assert got == {"digest": expected}, (
            f"{value!r} should hash as the text {text!r} to {expected!r}, got {got!r}"
        )

    refused = _execute(ctx, sfn, machine_arn, {"payload": None})
    assert refused["status"] == "FAILED", (
        f"hashing null should fail the execution, got {refused['status']!r} "
        f"output={refused.get('output')!r}"
    )
    cause = (
        "An error occurred while executing the state 'Digest' (entered at the event id #2). "
        f"There was an error while evaluating the intrinsic function: {call}. "
        "Invalid arguments in States.Hash"
    )
    assert (refused.get("error"), refused.get("cause")) == ("States.Runtime", cause), (
        f"expected States.Runtime with cause {cause!r}, got "
        f"{refused.get('error')!r} / {refused.get('cause')!r}"
    )
    assert refused.get("output") is None, f"the failed run still produced {refused.get('output')!r}"

    events = _event_log(sfn, refused["executionArn"])
    exited = [e["stateExitedEventDetails"]["name"] for e in events if e["type"] == "PassStateExited"]
    entered = [e["stateEnteredEventDetails"]["name"] for e in events
               if e["type"] == "PassStateEntered"]
    assert entered == ["Digest"], f"only 'Digest' should be entered, history entered {entered!r}"
    assert exited == [], f"no state should exit after the hash failed, history exited {exited!r}"
    ends = [e["type"] for e in events if e["type"].startswith("Execution")]
    assert ends == ["ExecutionStarted", "ExecutionFailed"], (
        f"history should hold ExecutionStarted then ExecutionFailed, got {ends!r}"
    )
    # Deleting here, inside the check's own budget, keeps the role alive until the machine is gone.
    _drop_machine(sfn, machine_arn, _wait_budget(ctx))

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
