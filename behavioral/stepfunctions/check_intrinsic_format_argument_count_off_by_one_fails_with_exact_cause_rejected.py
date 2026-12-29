"""intrinsic-format-argument-count-off-by-one-fails-with-exact-cause-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-format-argument-count-off-by-one-fails-with-exact-cause-rejected"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_TEMPLATE = "'<{}|{}>'"
_EXPRESSIONS = {
    "Exact": f"States.Format({_TEMPLATE}, $.left, $.right)",
    "Short": f"States.Format({_TEMPLATE}, $.left)",
    "Long": f"States.Format({_TEMPLATE}, $.left, $.right, $.extra)",
    "Alone": f"States.Format({_TEMPLATE})",
    "Plain": "States.Format('<->')",
    "Bare": "States.Format()",
}
_COUNT = "Invalid arguments in States.Format: number of arguments do not match the occurrences of {}."
_EMPTY = "Invalid arguments in States.Format: arguments cannot be empty."


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _states_role(ctx, iam) -> str:
    """A permissionless role that only Step Functions may assume; Pass states call nothing."""
    name = ctx.unique_name("sim2real-sfn-fmt-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _gone(sfn, arn: str) -> None:
    """Delete the machine and wait until it is DELETING or gone; its executions are all finished
    by then, so nothing runs under its role once this returns."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + 120
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still {status} 120 s after its delete")
        time.sleep(2)


def _definition() -> dict:
    """A Choice on $.case routes to one Pass state per Format call."""
    states = {
        "Route": {
            "Type": "Choice",
            "Choices": [
                {"Variable": "$.case", "StringEquals": key, "Next": key} for key in _EXPRESSIONS
            ],
        },
    }
    for key, expression in _EXPRESSIONS.items():
        states[key] = {"Type": "Pass", "Parameters": {"line.$": expression}, "End": True}
    return {"StartAt": "Route", "States": states}


def _create(ctx, sfn, role_arn: str) -> tuple[str, str]:
    """Create the machine, retrying only the refusal a new role gives until its trust propagates;
    returns its ARN, checked to name this Region, account and machine, and its name."""
    name = ctx.unique_name("sim2real-sfn-fmt-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(_definition()), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            ctx.on_cleanup(_teardown(lambda a=arn: _gone(sfn, a), "StateMachineDoesNotExist"))
            pattern = (
                rf"arn:[^:]+:states:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
                rf":stateMachine:{re.escape(name)}"
            )
            assert re.fullmatch(pattern, arn), f"stateMachineArn {arn!r} is not {pattern!r}"
            return arn, name
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _run(ctx, sfn, machine: tuple[str, str], payload: dict) -> dict:
    """Start one execution, check its ARN names this machine and the execution name sent, and
    poll DescribeExecution until it leaves RUNNING."""
    machine_arn, machine_name = machine
    name = ctx.unique_name("x")
    arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=name, input=json.dumps(payload)
    )["executionArn"]
    pattern = (
        rf"arn:[^:]+:states:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
        rf":execution:{re.escape(machine_name)}:{re.escape(name)}"
    )
    assert re.fullmatch(pattern, arn), f"executionArn {arn!r} is not {pattern!r}"
    deadline = time.monotonic() + 90
    while True:
        described = sfn.describe_execution(executionArn=arn)
        assert described["executionArn"] == arn, (
            f"DescribeExecution answered for {described['executionArn']!r}, not {arn!r}"
        )
        if described["status"] != "RUNNING":
            return described
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after 90 s: {described['status']!r}")
        time.sleep(1)


def _history(sfn, execution_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    return [event for page in pages for event in page["events"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.Format fails the execution with States.Runtime when its arguments are one short, one
    over or absent, each with its exact cause; a matching count and a slotless template render.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _create(ctx, sfn, _states_role(ctx, ctx.client("iam")))
    left, right, extra = ctx.unique_name("l"), ctx.unique_name("r"), ctx.unique_name("e")
    payload = {"left": left, "right": right, "extra": extra}

    for key, line in (("Exact", f"<{left}|{right}>"), ("Plain", "<->")):
        good = _run(ctx, sfn, machine, {"case": key, **payload})
        assert good["status"] == "SUCCEEDED", (
            f"{_EXPRESSIONS[key]} ended {good['status']!r}: error={good.get('error')!r} "
            f"cause={good.get('cause')!r}"
        )
        assert json.loads(good["output"]) == {"line": line}, (
            f"{_EXPRESSIONS[key]} rendered {good['output']!r}, expected {line!r}"
        )

    for key, clause in (("Short", _COUNT), ("Long", _COUNT), ("Alone", _COUNT), ("Bare", _EMPTY)):
        expression = _EXPRESSIONS[key]
        bad = _run(ctx, sfn, machine, {"case": key, **payload})
        assert bad["status"] == "FAILED", (
            f"{expression} ended {bad['status']!r} with output {bad.get('output')!r}"
        )
        events = _history(sfn, bad["executionArn"])
        entered = [e["id"] for e in events if e["type"] == "PassStateEntered"
                   and e["stateEnteredEventDetails"]["name"] == key]
        assert len(entered) == 1, f"{expression}: PassStateEntered ids {entered!r}, expected one"
        want = (
            "States.Runtime",
            f"An error occurred while executing the state '{key}' (entered at the event id "
            f"#{entered[0]}). There was an error while evaluating the intrinsic function: "
            f"{expression}. {clause}",
        )
        got = (bad.get("error"), bad.get("cause"))
        assert got == want, f"{expression}: error and cause {got!r}, expected {want!r}"
        assert bad.get("output") is None, f"{expression}: produced output {bad.get('output')!r}"
        kinds = [e["type"] for e in events]
        assert "PassStateExited" not in kinds, f"{expression}: the Pass state exited: {kinds!r}"
        assert kinds[-1] == "ExecutionFailed", f"{expression}: history ends with {kinds[-1]!r}"
        details = events[-1]["executionFailedEventDetails"]
        assert (details.get("error"), details.get("cause")) == want, (
            f"{expression}: ExecutionFailed event carries {details!r}, expected {want!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
