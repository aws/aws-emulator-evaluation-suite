"""intrinsic-array-unique-empty-single-unicode-and-mixed-type-elements."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-array-unique-empty-single-unicode-and-mixed-type-elements"
GROUP = "intrinsic_functions"
SERVICES = ["stepfunctions"]

_DONE = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _canon(values: list) -> list:
    """The elements as sorted canonical JSON text, so membership is compared without order."""
    return sorted(json.dumps(v, sort_keys=True, ensure_ascii=False) for v in values)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """States.ArrayUnique keeps an empty or one-element array as it is, compares strings by code
    point, tells a number, a string, a boolean and null apart, and compares objects by members in
    any key order; AWS documents no output order, so the unique elements are graded as a set.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _machine(ctx, sfn, _role(ctx), {
        "StartAt": "Dedupe",
        "States": {
            "Dedupe": {
                "Type": "Pass",
                "Parameters": {"items.$": "States.ArrayUnique($.items)"},
                "ResultPath": "$.out",
                "Next": "Measure",
            },
            "Measure": {
                "Type": "Pass",
                "Parameters": {
                    "items.$": "$.out.items",
                    "n.$": "States.ArrayLength($.out.items)",
                },
                "End": True,
            },
        },
    })

    cases = [
        ([], []),
        (["solo"], ["solo"]),
        (["\u00e9", "\u00e9", "e\u0301", "\u65e5\u672c", "\u65e5\u672c", "\U0001f600"],
         ["\u00e9", "e\u0301", "\u65e5\u672c", "\U0001f600"]),
        ([1, "1", True, "true", None, None, 1, 0, False],
         [1, "1", True, "true", None, 0, False]),
        ([{"a": 1, "b": [2]}, {"b": [2], "a": 1}, [1, 2], [2, 1], [1, 2]],
         [{"a": 1, "b": [2]}, [1, 2], [2, 1]]),
    ]
    for items, want in cases:
        desc = _execute(ctx, sfn, machine, {"items": items})
        assert desc["status"] == "SUCCEEDED", (
            f"ArrayUnique({items!r}) ended {desc['status']!r}: "
            f"error={desc.get('error')!r} cause={desc.get('cause')!r}"
        )
        out = json.loads(desc["output"])
        assert _canon(out["items"]) == _canon(want), (
            f"ArrayUnique({items!r}) gave {out['items']!r}, expected the elements {want!r}"
        )
        assert out["n"] == len(want), (
            f"ArrayLength of ArrayUnique({items!r}) gave {out['n']!r}, expected {len(want)}"
        )
    _retire(ctx, sfn, machine)


def _role(ctx) -> str:
    """A role Step Functions may assume; Pass states call nothing, so it carries no policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-uniq-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _machine(ctx, sfn, role_arn: str, definition: dict) -> str:
    """Create a STANDARD machine, retrying only while the new role is not yet assumable."""
    name = ctx.unique_name("sim2real-sfn-uniq-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, roleArn=role_arn, definition=json.dumps(definition),
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
            continue
        ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                                 "StateMachineDoesNotExist"))
        return arn
    raise AssertionError("CreateStateMachine never accepted the role")


def _retire(ctx, sfn, arn: str) -> None:
    """Delete the machine and poll until it is gone, so the role it uses outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    budget = max(30.0, _time_left(ctx) - 45.0)
    deadline = time.monotonic() + budget
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still {status!r} {budget:.0f} s after its delete")
        time.sleep(2)


def _execute(ctx, sfn, machine: str, payload: dict) -> dict:
    """Start one execution and poll DescribeExecution to a terminal status."""
    arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(payload))["executionArn"]
    ctx.on_cleanup(_teardown(lambda: _stop(sfn, arn), "ExecutionDoesNotExist"))
    deadline = time.monotonic() + max(20.0, min(120.0, _time_left(ctx) - 30.0))
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] in _DONE:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} at its deadline")
        time.sleep(1)


def _stop(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
