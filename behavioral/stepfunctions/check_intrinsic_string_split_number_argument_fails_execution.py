"""intrinsic-string-split-number-argument-fails-execution."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-string-split-number-argument-fails-execution"
GROUP = "intrinsic_functions"
SERVICES = ["stepfunctions"]

_DONE = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")

def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _gone(fn, *codes):
    """Run a delete; only the resource's own not-found codes count as already deleted."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _role(ctx):
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-splitnum-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "splitnum"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda n=name: _gone(lambda: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _drop_machine(sfn, arn, budget_s):
    """Delete the machine and wait until it can no longer be described."""
    _gone(lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist")
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still describable {budget_s:.0f}s after delete")
        time.sleep(2)


def _machine(ctx, definition, role_arn):
    sfn = ctx.client("stepfunctions")
    name = ctx.unique_name("sim2real-splitnum-sm-")
    delay = 1.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": "splitnum"}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A role created moments ago may not yet be assumable by the service.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    ctx.on_cleanup(lambda a=arn: _drop_machine(sfn, a, 40.0))
    return arn


def _execute(ctx, sm_arn, payload):
    sfn = ctx.client("stepfunctions")
    ex_arn = sfn.start_execution(
        stateMachineArn=sm_arn, name=ctx.unique_name("sim2real-splitnum-x-"),
        input=json.dumps(payload),
    )["executionArn"]
    deadline = time.monotonic() + max(20.0, min(120.0, _time_left(ctx) - 60.0))
    while True:
        desc = sfn.describe_execution(executionArn=ex_arn)
        if desc["status"] in _DONE:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} at its deadline")
        time.sleep(1)


def _states(sfn, ex_arn, suffix):
    """Names of the states whose history event type ends with ``suffix``."""
    names = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=ex_arn):
        for ev in page["events"]:
            if ev["type"].endswith(suffix):
                key = "stateEnteredEventDetails" if suffix == "StateEntered" else "stateExitedEventDetails"
                names.append(ev[key]["name"])
    return names


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.StringSplit over a number fails the execution with States.Runtime naming the
    intrinsic before the next state is entered; the same machine splits a comma-separated string.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    definition = {
        "StartAt": "Split",
        "States": {
            "Split": {"Type": "Pass", "Parameters": {"parts.$": "States.StringSplit($.v, ',')"},
                      "Next": "After"},
            "After": {"Type": "Pass", "End": True},
        },
    }
    sm_arn = _machine(ctx, definition, _role(ctx))

    good = _execute(ctx, sm_arn, {"v": "red,green,blue"})
    assert good["status"] == "SUCCEEDED", (
        f"splitting a string must succeed, got {good['status']!r} error={good.get('error')!r} "
        f"cause={good.get('cause')!r}"
    )
    out = json.loads(good["output"])
    assert out == {"parts": ["red", "green", "blue"]}, f"split of 'red,green,blue' gave {out!r}"
    assert _states(sfn, good["executionArn"], "StateEntered") == ["Split", "After"], (
        f"control entered {_states(sfn, good['executionArn'], 'StateEntered')!r}"
    )

    bad = _execute(ctx, sm_arn, {"v": 4096})
    assert bad["status"] == "FAILED", (
        f"StringSplit over a number must fail the execution, got {bad['status']!r} "
        f"output={bad.get('output')!r}"
    )
    assert bad.get("error") == "States.Runtime", (
        f"expected error 'States.Runtime', got {bad.get('error')!r} cause={bad.get('cause')!r}"
    )
    assert "States.StringSplit" in (bad.get("cause") or ""), (
        f"the failure cause must name States.StringSplit, got {bad.get('cause')!r}"
    )
    assert bad.get("output") is None, f"the failed execution produced output {bad.get('output')!r}"
    entered = _states(sfn, bad["executionArn"], "StateEntered")
    exited = _states(sfn, bad["executionArn"], "StateExited")
    assert entered == ["Split"] and exited == [], (
        f"only Split may be entered and none exited: entered={entered!r} exited={exited!r}"
    )

    # Deleting takes longer than the teardown window, so the body waits for it before the role goes.
    _drop_machine(sfn, sm_arn, max(30.0, min(240.0, _time_left(ctx) - 40.0)))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
