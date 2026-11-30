"""array-length-counts-top-level-elements-at-its-edges."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "array-length-counts-top-level-elements-at-its-edges"
GROUP = "intrinsic_functions"
SERVICES = ["stepfunctions"]

# Arrays at the edges of the count: none, one element of each falsy kind, nesting that
# must not be flattened, and multi-byte strings whose byte length differs from their count.
_ARRAYS = {
    "empty": [],
    "single_zero": [0],
    "single_null": [None],
    "single_false": [False],
    "single_empty_object": [{}],
    "nested": [[1, 2, 3], [], [[4]]],
    "unicode": ["日本語", "é", "🙂", ""],
}

_STATES_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _wait_budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 20.0))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _machine_role(ctx) -> str:
    """A role Step Functions may assume; Pass states need no permissions."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-arrlen-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_STATES_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _delete_machine_and_wait(sfn, arn: str, budget_s: float = 45.0) -> None:
    """Delete the machine and poll until it reads DELETING or is gone, before its role goes."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine not DELETING {budget_s:.0f}s after delete")
        time.sleep(2.0)


def _create_machine(ctx, sfn, definition: dict, role_arn: str) -> str:
    """Create a STANDARD machine, retrying while the new role's trust is not yet visible."""
    name = ctx.unique_name("sim2real-arrlen-sm-")
    last = None
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            last = exc
            time.sleep(min(2.0 * (attempt + 1), 8.0))
            continue
        ctx.on_cleanup(lambda a=arn: _delete_machine_and_wait(sfn, a))
        return arn
    raise AssertionError(f"CreateStateMachine refused the new role after 10 attempts: {last!r}")


def _finish(ctx, sfn, machine_arn: str, payload: dict) -> dict:
    exec_arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("arrlen-run-"),
        input=json.dumps(payload),
    )["executionArn"]
    budget = _wait_budget(ctx, 90.0)
    deadline = time.monotonic() + budget
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {budget:.0f}s")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """States.ArrayLength counts only top-level elements: 0 for an empty array, 1 for a single
    zero, null, false or empty object, nested arrays as one each, and strings by element.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _machine_role(ctx)
    params = {f"{k}.$": f"States.ArrayLength($.arrays.{k})" for k in _ARRAYS}
    # Arrays built by other intrinsics: no arguments, and two path arguments.
    params["built_empty.$"] = "States.ArrayLength(States.Array())"
    params["built_pair.$"] = "States.ArrayLength(States.Array($.arrays.nested, $.arrays.empty))"
    definition = {
        "StartAt": "Count",
        "States": {
            "Count": {"Type": "Pass", "Parameters": params, "ResultPath": "$.lengths",
                      "End": True},
        },
    }
    machine_arn = _create_machine(ctx, sfn, definition, role_arn)

    desc = _finish(ctx, sfn, machine_arn, {"arrays": _ARRAYS})
    assert desc["status"] == "SUCCEEDED", (
        f"execution ended {desc['status']!r}: error={desc.get('error')!r} "
        f"cause={desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])
    assert out["arrays"] == _ARRAYS, f"the input arrays changed in the output: {out['arrays']!r}"

    lengths = out["lengths"]
    expected = {k: len(v) for k, v in _ARRAYS.items()}
    expected.update({"built_empty": 0, "built_pair": 2})
    assert lengths == expected, f"ArrayLength results {lengths!r}, expected {expected!r}"
    kinds = {k: type(v).__name__ for k, v in lengths.items()}
    assert set(kinds.values()) == {"int"}, f"ArrayLength must return JSON integers, got {kinds!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
