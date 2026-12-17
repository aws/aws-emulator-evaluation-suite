"""parallel-catch-takes-distributed-map-tolerated-failure-threshold-breach."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parallel-catch-takes-distributed-map-tolerated-failure-threshold-breach"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_ASSUME_BY_STATES = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})

# One item of two fails; whether the Map run tolerates it comes from the execution input.
_ITEMS = [{"v": "fine"}, {"v": "broken"}]


def _machine_definition() -> str:
    item_flow = {
        "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "EXPRESS"},
        "StartAt": "Inspect",
        "States": {
            "Inspect": {
                "Type": "Choice",
                "Choices": [{"Variable": "$.v", "StringEquals": "broken", "Next": "Reject"}],
                "Default": "Accept",
            },
            "Reject": {"Type": "Fail", "Error": "ItemBroke", "Cause": "item marked broken"},
            "Accept": {"Type": "Succeed"},
        },
    }
    fan_out = {
        "Type": "Map",
        "ItemsPath": "$.items",
        "MaxConcurrency": 2,
        "ToleratedFailureCountPath": "$.tolerate",
        "ItemProcessor": item_flow,
        "End": True,
    }
    return json.dumps({
        "StartAt": "Split",
        "States": {
            "Split": {
                "Type": "Parallel",
                "Branches": [{"StartAt": "FanOut", "States": {"FanOut": fan_out}}],
                "ResultPath": "$.branches",
                "Catch": [
                    {"ErrorEquals": ["ItemBroke"], "ResultPath": "$.itemError",
                     "Next": "ItemRoute"},
                    {"ErrorEquals": ["States.ExceedToleratedFailureThreshold"],
                     "ResultPath": "$.thresholdError", "Next": "ThresholdRoute"},
                ],
                "Next": "Clean",
            },
            "ItemRoute": {"Type": "Pass", "Result": "item", "ResultPath": "$.route", "End": True},
            "ThresholdRoute": {"Type": "Pass", "Result": "threshold", "ResultPath": "$.route",
                               "End": True},
            "Clean": {"Type": "Pass", "Result": "clean", "ResultPath": "$.route", "End": True},
        },
    })


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every error but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(20.0, min(cap_s, left - 60.0))


def _remove_machine(sfn, arn: str, budget_s: float) -> None:
    """Delete the machine and read it until it is gone, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still readable {budget_s:.0f}s after delete")
        time.sleep(2)


def _settled(sfn, ctx, execution_arn: str) -> dict:
    deadline = time.monotonic() + _budget(ctx, 240.0)
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError("execution still RUNNING at its deadline")
        time.sleep(2)


def _only_map_run(sfn, ctx, execution_arn: str) -> dict:
    """The single Map run the execution started, read until it leaves RUNNING."""
    runs = [r for page in sfn.get_paginator("list_map_runs").paginate(executionArn=execution_arn)
            for r in page["mapRuns"]]
    assert len(runs) == 1, f"expected one Map run for the execution, found {len(runs)}"
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        run = sfn.describe_map_run(mapRunArn=runs[0]["mapRunArn"])
        if run["status"] != "RUNNING":
            return run
        if time.monotonic() > deadline:
            raise AssertionError("Map run still RUNNING after its execution ended")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Distributed Map in a Parallel branch that exceeds its tolerated failure count fails the
    branch with States.ExceedToleratedFailureThreshold, which the Parallel's Catch naming it takes
    ahead of the item's own error; at the count the same failure is tolerated and the branch ends.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/state-map-distributed.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-dmtol-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_ASSUME_BY_STATES,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    machine_name = ctx.unique_name("sim2real-dmtol-")
    partition = role_arn.split(":")[1]
    own_machine = f"arn:{partition}:states:{ctx.region}:{ctx.account}:stateMachine:{machine_name}"
    own_runs = f"arn:{partition}:states:{ctx.region}:{ctx.account}:execution:{machine_name}/*"
    iam.put_role_policy(
        RoleName=role_name, PolicyName="child-runs",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "states:StartExecution", "Resource": own_machine},
                {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
                 "Resource": own_runs},
            ],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="child-runs"),
        "NoSuchEntity",
    ))

    machine_arn = None
    for attempt in range(10):
        try:
            machine_arn = sfn.create_state_machine(
                name=machine_name, roleArn=role_arn, definition=_machine_definition(),
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A just-created role is not assumable by the service principal for a few seconds.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    assert machine_arn == own_machine, (
        f"CreateStateMachine returned an ARN not of the form arn:<partition>:states:<region>:"
        f"<account>:stateMachine:<name> (length {len(machine_arn or '')})"
    )
    ctx.on_cleanup(_teardown(lambda: _remove_machine(sfn, machine_arn, 45.0),
                             "StateMachineDoesNotExist"))

    # At the count: one failed item of two, one tolerated, so the branch ends normally.
    for attempt in range(6):
        tolerant = sfn.start_execution(
            stateMachineArn=machine_arn, input=json.dumps({"items": _ITEMS, "tolerate": 1}),
        )["executionArn"]
        done = _settled(sfn, ctx, tolerant)
        # The Map run assumes the role itself; a role seconds old is refused until IAM settles.
        not_assumable = (done["status"] == "FAILED"
                         and done.get("error") == "States.ItemReaderFailed"
                         and "failed to assume the provided role" in done.get("cause", ""))
        if not not_assumable or attempt == 5:
            break
        time.sleep(min(2 ** attempt, 8))
    assert done["status"] == "SUCCEEDED", (
        f"a failure within the tolerated count should not fail the branch; execution ended "
        f"{done['status']!r} error={done.get('error')!r}"
    )
    out = json.loads(done["output"])
    expected_branch = [{"v": "fine"},
                       {"Status": "FAILED", "Error": "ItemBroke", "Cause": "item marked broken"}]
    assert out == {"items": _ITEMS, "tolerate": 1, "branches": [expected_branch],
                   "route": "clean"}, (
        f"the tolerated run should reach Clean with the failed item recorded in place in the "
        f"branch result and no catcher taken, output was {out!r}"
    )
    tolerated_run = _only_map_run(sfn, ctx, tolerant)
    assert tolerated_run["status"] == "SUCCEEDED", (
        f"the Map run within its threshold should be SUCCEEDED, was {tolerated_run['status']!r}"
    )
    counts = tolerated_run["itemCounts"]
    assert (counts["total"], counts["succeeded"], counts["failed"]) == (2, 1, 1), (
        f"tolerated Map run item counts total/succeeded/failed were "
        f"{(counts['total'], counts['succeeded'], counts['failed'])!r}, expected (2, 1, 1)"
    )
    assert tolerated_run["toleratedFailureCount"] == 1, (
        f"the Map run should carry the count read from input, 1; got "
        f"{tolerated_run['toleratedFailureCount']!r}"
    )

    # Just past the count: the same failed item with none tolerated breaches the threshold.
    strict = sfn.start_execution(
        stateMachineArn=machine_arn, input=json.dumps({"items": _ITEMS, "tolerate": 0}),
    )["executionArn"]
    caught = _settled(sfn, ctx, strict)
    assert caught["status"] == "SUCCEEDED", (
        f"the Parallel's Catch should absorb the breach; execution ended {caught['status']!r} "
        f"error={caught.get('error')!r}"
    )
    out = json.loads(caught["output"])
    assert out.get("route") == "threshold", (
        f"the threshold catcher should be taken, not the item's own error; route was "
        f"{out.get('route')!r}, output keys {sorted(out)!r}"
    )
    assert "itemError" not in out and "branches" not in out, (
        f"only the threshold catcher's ResultPath should be written, output keys {sorted(out)!r}"
    )
    recorded = out.get("thresholdError")
    assert isinstance(recorded, dict) and sorted(recorded) == ["Cause", "Error"], (
        f"the catcher should record an Error and Cause object at its ResultPath, got {recorded!r}"
    )
    assert (recorded["Error"], recorded["Cause"]) == (
        "States.ExceedToleratedFailureThreshold",
        "The specified tolerated failure threshold was exceeded",
    ), f"the catcher recorded {recorded!r}, not the threshold error and its cause"
    assert out["items"] == _ITEMS and out["tolerate"] == 0, (
        f"the catcher should keep the original input beside its ResultPath, output was {out!r}"
    )
    breached_run = _only_map_run(sfn, ctx, strict)
    assert breached_run["status"] == "FAILED", (
        f"the Map run past its threshold should be FAILED, was {breached_run['status']!r}"
    )
    assert breached_run["itemCounts"]["failed"] == 1, (
        f"the breached Map run should count the failed item, counts {breached_run['itemCounts']!r}"
    )
    assert breached_run["toleratedFailureCount"] == 0, (
        f"the Map run should carry the count read from input, 0; got "
        f"{breached_run['toleratedFailureCount']!r}"
    )

    # Deleting here, inside the body's budget, lets the machine finish deleting before its role goes.
    _remove_machine(sfn, machine_arn, _budget(ctx, 180.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
