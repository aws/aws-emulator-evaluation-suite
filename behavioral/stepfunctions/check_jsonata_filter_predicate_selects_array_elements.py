"""jsonata-filter-predicate-selects-array-elements."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-filter-predicate-selects-array-elements"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_ASSUME_BY_STATES = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}

_FINISHED = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own ``not_found`` codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_machine_and_wait(sfn, arn, budget_s=45.0):
    """Delete the state machine, then poll until it is gone so its role outlives it."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return
        raise
    stop = time.monotonic() + budget_s
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"state machine still {status!r} {budget_s:.0f} s after its delete")
        time.sleep(2)


def _create_workflow(ctx, sfn, definition):
    """A STANDARD state machine under a fresh execution role with no permissions."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-sfnfilter-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_ASSUME_BY_STATES),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-sfnfilter-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A just-created role can take a few seconds before Step Functions may assume it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda a=arn: _delete_machine_and_wait(sfn, a))
    return arn


def _run_to_end(ctx, sfn, machine_arn, payload):
    """Start one execution and poll DescribeExecution until it leaves RUNNING."""
    exec_arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("run-"), input=json.dumps(payload),
    )["executionArn"]
    deadline = time.monotonic() + max(20.0, _time_left(ctx) - 30.0)
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] in _FINISHED:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} at the deadline")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """$filter keeps the elements of the execution input for which its predicate holds, passes
    the index as a second argument, and returns a lone match as a value rather than an array.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": "Select",
        "States": {
            "Select": {
                "Type": "Pass",
                "Output": {
                    "odd": "{% $filter($states.input.nums, function($v){ $v % 2 = 1 }) %}",
                    "tail": "{% $filter($states.input.nums, function($v, $i){ $i >= 3 }) %}",
                    "big": "{% $filter($states.input.items, function($o){ $o.qty > 10 }) %}",
                    "lone": "{% $filter($states.input.nums, function($v){ $v = 4 }) %}",
                },
                "End": True,
            },
        },
    }
    machine = _create_workflow(ctx, sfn, definition)

    nums = [7, 2, 9, 4, 11, 6]
    items = [{"sku": "a", "qty": 3}, {"sku": "b", "qty": 12}, {"sku": "c", "qty": 40}]
    desc = _run_to_end(ctx, sfn, machine, {"nums": nums, "items": items})
    assert desc["status"] == "SUCCEEDED", (
        f"execution ended {desc['status']!r}: error={desc.get('error')!r} cause={desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])

    want_odd = [v for v in nums if v % 2 == 1]
    assert out.get("odd") == want_odd, f"odd filter gave {out.get('odd')!r}, expected {want_odd!r}"
    want_tail = nums[3:]
    assert out.get("tail") == want_tail, (
        f"index-aware filter gave {out.get('tail')!r}, expected {want_tail!r}"
    )
    want_big = [o for o in items if o["qty"] > 10]
    assert out.get("big") == want_big, f"object filter gave {out.get('big')!r}, expected {want_big!r}"
    assert out.get("lone") == 4, (
        f"a single match must come back as the bare value 4, got {out.get('lone')!r}"
    )
    # Deletion is asynchronous; wait here, where the budget allows it, until the machine is gone.
    _delete_machine_and_wait(sfn, machine, max(30.0, _time_left(ctx) - 60.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
