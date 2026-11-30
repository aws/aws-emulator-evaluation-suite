"""intrinsic-json-merge-wrong-argument-count-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-json-merge-wrong-argument-count-rejected"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_THREE = "States.JsonMerge($.left, $.right, false)"
_SHORT = "States.JsonMerge($.left, $.right)"
_LONG = "States.JsonMerge($.left, $.right, false, false)"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _quiet_if_gone(delete, *codes: str):
    """A cleanup callable: a delete answering one of ``codes`` means already gone; anything else raises."""

    def go() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _role_goes_last(iam, sfn, name: str, users: list) -> None:
    """Refuse to delete the role while any machine made with it still exists, even DELETING."""
    for arn in users:
        try:
            left = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                raise
        else:
            raise AssertionError(f"role kept because a machine made with it is still {left!r}")
    iam.delete_role(RoleName=name)


def _execution_role(ctx, iam, sfn, users: list) -> str:
    """A role only Step Functions may assume; Pass and Choice states need no permissions."""
    name = ctx.unique_name("sim2real-jmerge-role-")
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "states.amazonaws.com"}}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(policy),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_quiet_if_gone(lambda: _role_goes_last(iam, sfn, name, users), "NoSuchEntity"))
    return arn


def _stop_then_delete(sfn, machine: str, wait_s: float) -> None:
    """Stop what still runs, delete the machine, then poll until DescribeStateMachine says gone."""
    for page in sfn.get_paginator("list_executions").paginate(
        stateMachineArn=machine, statusFilter="RUNNING"
    ):
        for item in page["executions"]:
            sfn.stop_execution(executionArn=item["executionArn"])
    sfn.delete_state_machine(stateMachineArn=machine)
    give_up = time.monotonic() + wait_s
    gap = 2.0
    while True:
        try:
            now = sfn.describe_state_machine(stateMachineArn=machine)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > give_up:
            raise AssertionError(f"state machine still {now!r} {wait_s:.0f}s after DeleteStateMachine")
        time.sleep(gap)
        gap = min(gap * 1.5, 10.0)


def _new_machine(sfn, name: str, definition: dict, role_arn: str) -> str:
    """Create the machine, backing off while IAM has not yet propagated the new role."""
    body = json.dumps(definition)
    tries = 8
    for n in range(tries):
        try:
            return sfn.create_state_machine(
                name=name, definition=body, roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or n == tries - 1:
                raise
            time.sleep(min(2 ** n, 15))
    raise AssertionError("the create loop ended without a machine")


def _run_to_end(ctx, sfn, machine: str, data: dict) -> tuple[str, dict]:
    """StartExecution, then DescribeExecution until the status is terminal."""
    arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(data))["executionArn"]
    limit = time.monotonic() + max(20.0, min(120.0, _time_left(ctx) - 60.0))
    while True:
        seen = sfn.describe_execution(executionArn=arn)
        if seen["status"] != "RUNNING":
            return arn, seen
        if time.monotonic() > limit:
            raise AssertionError(f"execution of branch {data['branch']!r} was still RUNNING")
        time.sleep(1)


def _events(sfn, arn: str) -> list:
    out = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=arn):
        out.extend(page["events"])
    return out


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.JsonMerge needs exactly three arguments: two or four fail the execution with
    States.Runtime before the state exits, and the three-argument form merges shallowly.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    users: list = []
    role_arn = _execution_role(ctx, ctx.client("iam"), sfn, users)

    branches = {"MergeThree": _THREE, "MergeTwo": _SHORT, "MergeFour": _LONG}
    definition = {
        "StartAt": "Branch",
        "States": {
            "Branch": {
                "Type": "Choice",
                "Choices": [
                    {"Variable": "$.branch", "StringEquals": b, "Next": b} for b in branches
                ],
            },
        },
    }
    for b, expr in branches.items():
        definition["States"][b] = {"Type": "Pass", "Parameters": {"merged.$": expr}, "End": True}
    machine = _new_machine(sfn, ctx.unique_name("sim2real-jmerge-"), definition, role_arn)
    users.append(machine)
    ctx.on_cleanup(_quiet_if_gone(lambda: _stop_then_delete(sfn, machine, 25.0),
                                  "StateMachineDoesNotExist"))

    marker = ctx.unique_name("m-")
    left = {"owner": marker, "shared": {"from": "left", "keep": 1}, "onlyLeft": [1, 2]}
    right = {"shared": {"from": "right"}, "onlyRight": None}
    data = {"left": left, "right": right}

    _, ok = _run_to_end(ctx, sfn, machine, {**data, "branch": "MergeThree"})
    assert ok["status"] == "SUCCEEDED", (
        f"{_THREE} must succeed, got {ok['status']!r} error={ok.get('error')!r} cause={ok.get('cause')!r}"
    )
    want = dict(left)
    want.update(right)
    got = json.loads(ok["output"])["merged"]
    assert got == want, f"{_THREE} must merge shallowly with the right object winning: want {want!r}, got {got!r}"

    for branch, expr in (("MergeTwo", _SHORT), ("MergeFour", _LONG)):
        arn, bad = _run_to_end(ctx, sfn, machine, {**data, "branch": branch})
        assert bad["status"] == "FAILED", (
            f"{expr} must fail the execution, got {bad['status']!r} with output {bad.get('output')!r}"
        )
        assert bad.get("error") == "States.Runtime", (
            f"{expr} must fail with 'States.Runtime', got {bad.get('error')!r}"
        )
        suffix = (
            f"There was an error while evaluating the intrinsic function: {expr}. "
            "Invalid arguments in States.JsonMerge"
        )
        cause = bad.get("cause") or ""
        assert cause.endswith(suffix), f"cause for {expr} should end with {suffix!r}, got {cause!r}"
        assert bad.get("output") is None, f"{expr} produced output {bad.get('output')!r}"

        history = _events(sfn, arn)
        names_in = [e["stateEnteredEventDetails"]["name"] for e in history
                    if e["type"] == "PassStateEntered"]
        names_out = [e["stateExitedEventDetails"]["name"] for e in history
                     if e["type"] == "PassStateExited"]
        assert names_in == [branch], f"{expr}: expected only {branch!r} entered, got {names_in!r}"
        assert names_out == [], f"{expr}: no Pass state may exit, but {names_out!r} did"
        final = history[-1]
        assert final["type"] == "ExecutionFailed", (
            f"{expr}: history should end in ExecutionFailed, ends in {final['type']!r}"
        )
        assert final["executionFailedEventDetails"].get("error") == "States.Runtime", (
            f"{expr}: ExecutionFailed details {final['executionFailedEventDetails']!r}"
        )

    # The role may go only after the machine is gone, so the wait happens here, not in cleanup.
    _stop_then_delete(sfn, machine, max(30.0, min(240.0, _time_left(ctx) - 45.0)))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
