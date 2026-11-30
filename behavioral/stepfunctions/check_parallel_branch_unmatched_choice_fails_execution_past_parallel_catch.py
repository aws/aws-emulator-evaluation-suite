"""parallel-branch-unmatched-choice-fails-execution-past-parallel-catch."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parallel-branch-unmatched-choice-fails-execution-past-parallel-catch"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_TAGS = [{"key": "sim2real", "value": "branch-nochoice-catch"}]
_TERMINAL = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")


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


def _wait_s(ctx, cap: float) -> float:
    """A wait bounded by the check's remaining time, never below a short floor."""
    left = ctx.time_left()
    if left is None:
        return cap
    return max(10.0, min(cap, left - 30.0))


def _delete_machine(sfn, arn: str) -> None:
    """Delete the state machine; return once it is gone, or DELETING with no running execution
    left to use its role."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + 45.0
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        running = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING",
                                      maxResults=1)["executions"]
        if status == "DELETING" and not running:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine {status!r} with running executions 45 s after "
                                 "DeleteStateMachine")
        time.sleep(2)


def _stop_if_running(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _execute(ctx, sfn, machine: str, payload: dict) -> dict:
    """Start one execution and poll it to a terminal status."""
    arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(payload))["executionArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: _stop_if_running(sfn, a), "ExecutionDoesNotExist"))
    deadline = time.monotonic() + _wait_s(ctx, 90.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] in _TERMINAL:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} when its wait ran out")
        time.sleep(1)


def _definition() -> dict:
    """A Parallel whose second branch is a Choice with no Default."""
    return {
        "StartAt": "Fan",
        "States": {
            "Fan": {
                "Type": "Parallel",
                "Branches": [
                    {"StartAt": "Marker", "States": {
                        "Marker": {"Type": "Pass", "Result": "sibling-done", "End": True}}},
                    {"StartAt": "Route", "States": {
                        "Route": {"Type": "Choice", "Choices": [
                            {"Variable": "$.kind", "StringEquals": "known", "Next": "Known"}]},
                        "Known": {"Type": "Pass", "Result": "matched", "End": True}}},
                ],
                "ResultPath": "$.branches",
                "Catch": [
                    {"ErrorEquals": ["States.NoChoiceMatched"], "ResultPath": "$.caught",
                     "Next": "ViaNoChoice"},
                    {"ErrorEquals": ["States.ALL"], "ResultPath": "$.caught",
                     "Next": "ViaAnyError"},
                ],
                "End": True,
            },
            "ViaAnyError": {"Type": "Pass", "Result": "any-error", "ResultPath": "$.route",
                            "End": True},
            "ViaNoChoice": {"Type": "Pass", "Result": "no-choice", "ResultPath": "$.route",
                            "End": True},
        },
    }


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Choice with no Default and no matching rule inside a Parallel branch fails the execution
    with States.Runtime, which neither a States.NoChoiceMatched nor a States.ALL Parallel catcher takes.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-sfn-exec-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": "branch-nochoice-catch"}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    machine_name = ctx.unique_name("sim2real-sm-nochoice-")
    machine = None
    for attempt in range(10):
        try:
            machine = sfn.create_state_machine(
                name=machine_name, definition=json.dumps(_definition()), roleArn=role_arn,
                tags=_TAGS)["stateMachineArn"]
            break
        except ClientError as exc:
            # A just-created role is not yet assumable by the service.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_teardown(lambda: _delete_machine(sfn, machine), "StateMachineDoesNotExist"))

    # Legal neighbour: an input the Choice rule matches lets both branches finish.
    matched = _execute(ctx, sfn, machine, {"kind": "known"})
    assert matched["status"] == "SUCCEEDED", (
        f"the matching input ended {matched['status']!r}: {matched.get('error')!r} "
        f"{matched.get('cause')!r}")
    out = json.loads(matched["output"])
    assert out == {"kind": "known", "branches": ["sibling-done", "matched"]}, (
        f"the matching input produced {out!r}, expected both branch results and no catch")

    # The broken thing: no rule matches and the Choice names no Default. The branch fails with
    # States.Runtime, which neither States.NoChoiceMatched nor States.ALL catches.
    unmatched = _execute(ctx, sfn, machine, {"kind": "unlisted"})
    assert unmatched["status"] == "FAILED", (
        f"an unmatched Choice without a Default must fail the execution past the Parallel's "
        f"catchers, but it ended {unmatched['status']!r} with output {unmatched.get('output')!r}")
    assert unmatched.get("error") == "States.Runtime", (
        f"the execution failed with {unmatched.get('error')!r}, expected States.Runtime")
    assert unmatched.get("output") is None, (
        f"a failed execution must carry no output, got {unmatched.get('output')!r}")

    history = sfn.get_execution_history(executionArn=unmatched["executionArn"], maxResults=100)
    events = history["events"]
    entered = [e["stateEnteredEventDetails"]["name"] for e in events
               if "stateEnteredEventDetails" in e]
    assert "ViaNoChoice" not in entered and "ViaAnyError" not in entered, (
        f"no Parallel catcher may run for States.Runtime; states entered: {entered!r}")
    assert "Route" in entered and "Known" not in entered, (
        f"the branch must enter the Choice and none of its targets: {entered!r}")
    failures = [e["executionFailedEventDetails"]["error"] for e in events
                if e["type"] == "ExecutionFailed"]
    assert failures == ["States.Runtime"], (
        f"history must end in one ExecutionFailed with States.Runtime, got {failures!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
