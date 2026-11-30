"""intrinsic-json-merge-with-empty-object-returns-other-side-and-keeps-null."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-json-merge-with-empty-object-returns-other-side-and-keeps-null"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]


def _definition() -> dict:
    """Each field merges two objects read from the execution input."""
    return {
        "StartAt": "Merge",
        "States": {
            "Merge": {
                "Type": "Pass",
                "Parameters": {
                    "empty_left.$": "States.JsonMerge($.none, $.order, false)",
                    "empty_right.$": "States.JsonMerge($.order, $.none, false)",
                    "patched.$": "States.JsonMerge($.order, $.patch, false)",
                },
                "End": True,
            }
        },
    }


def _wait_budget(ctx) -> float:
    left = ctx.time_left()
    return 120.0 if left is None else max(10.0, min(120.0, left - 30.0))


def _gone(fn, code: str) -> None:
    """Run a delete; only `code` means it was already absent."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != code:
            raise


def _make_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-merge-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _drop_machine(sfn, arn: str) -> None:
    """Delete the machine and wait until it no longer resolves, so its role outlives it."""
    _gone(lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist")
    for _ in range(20):
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(2)
    raise AssertionError("state machine still resolves 40 s after its delete")


def _retire(ctx, sfn, arn: str) -> None:
    """Delete the machine and poll until DescribeStateMachine reports it does not exist."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + _wait_budget(ctx)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"deleted state machine still resolves, status {status!r}")
        time.sleep(2)


def _make_machine(ctx, role_arn: str) -> str:
    """Create the machine, retrying only while the new role is not yet assumable."""
    sfn = ctx.client("stepfunctions")
    name = ctx.unique_name("sim2real-sfn-merge-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(_definition()), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
            continue
        ctx.on_cleanup(lambda a=arn: _drop_machine(sfn, a))
        return arn
    raise AssertionError("unreachable")


def _stop_running(sfn, arn: str) -> None:
    """Stop the execution if it is still running; a deleted machine's executions may be gone."""
    try:
        status = sfn.describe_execution(executionArn=arn)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ExecutionDoesNotExist":
            return
        raise
    if status == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _execute(ctx, sm_arn: str, payload: dict) -> dict:
    """Start one execution and return DescribeExecution once it leaves RUNNING."""
    sfn = ctx.client("stepfunctions")
    ex = sfn.start_execution(stateMachineArn=sm_arn, name=ctx.unique_name("merge-"),
                             input=json.dumps(payload))["executionArn"]
    ctx.on_cleanup(lambda a=ex: _stop_running(sfn, a))
    deadline = time.monotonic() + _wait_budget(ctx)
    while True:
        desc = sfn.describe_execution(executionArn=ex)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at its deadline: {desc['status']!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """States.JsonMerge with an empty object on either side returns the other object unchanged,
    nulls and arrays included, and a later null value overrides the earlier key instead of dropping it.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sm_arn = _make_machine(ctx, _make_role(ctx))
    order = {"sku": "TB-17", "qty": 3, "note": None, "lines": [1, 2], "ship": {"zone": "n"}}
    patch = {"qty": 4, "ship": None, "gift": True}

    desc = _execute(ctx, sm_arn, {"none": {}, "order": order, "patch": patch})
    assert desc["status"] == "SUCCEEDED", (
        f"the merge execution must succeed, got {desc['status']!r} "
        f"error={desc.get('error')!r} cause={desc.get('cause')!r}")
    out = json.loads(desc["output"])
    assert out.get("empty_left") == order, (
        f"merging {{}} with the order must return the order, got {out.get('empty_left')!r}")
    assert out.get("empty_right") == order, (
        f"merging the order with {{}} must return the order, got {out.get('empty_right')!r}")
    want = {"sku": "TB-17", "qty": 4, "note": None, "lines": [1, 2], "ship": None, "gift": True}
    assert out.get("patched") == want, (
        f"the later object's keys, null included, must win: expected {want!r}, "
        f"got {out.get('patched')!r}")
    assert set(out) == {"empty_left", "empty_right", "patched"}, (
        f"Parameters must yield exactly its three fields, got {sorted(out)!r}")

    _retire(ctx, ctx.client("stepfunctions"), sm_arn)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
