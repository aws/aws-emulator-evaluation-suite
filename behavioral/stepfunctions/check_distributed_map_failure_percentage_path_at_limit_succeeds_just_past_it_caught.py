"""distributed-map-failure-percentage-path-at-limit-succeeds-just-past-it-caught."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "distributed-map-failure-percentage-path-at-limit-succeeds-just-past-it-caught"
GROUP = "distributed_map"
SERVICES = ["stepfunctions"]

# DeleteStateMachine returns at once; the machine reads DELETING while child executions drain.
_DELETE_WAIT_S = 600.0
_RUN_WAIT_S = 240.0
_FINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}
_THRESHOLD = "States.ExceedToleratedFailureThreshold"
# One of four crates is cracked: exactly 25 percent of the items fail.
_CRATES = [{"crate": 1, "sound": False}, {"crate": 2, "sound": True},
           {"crate": 3, "sound": True}, {"crate": 4, "sound": True}]
_DEFINITION = {
    "StartAt": "Inspect",
    "States": {
        "Inspect": {
            "Type": "Map",
            "ItemsPath": "$.crates",
            "MaxConcurrency": 1,
            "ToleratedFailurePercentagePath": "$.tolerance",
            "ItemProcessor": {
                "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "STANDARD"},
                "StartAt": "Sound",
                "States": {
                    "Sound": {"Type": "Choice",
                              "Choices": [{"Variable": "$.sound", "BooleanEquals": True,
                                           "Next": "Shelve"}],
                              "Default": "Cracked"},
                    "Shelve": {"Type": "Pass", "End": True},
                    "Cracked": {"Type": "Fail", "Error": "Crate.Cracked", "Cause": "crate cracked"},
                },
            },
            "ResultPath": None,
            "Catch": [{"ErrorEquals": [_THRESHOLD], "ResultPath": "$.overflow", "Next": "Quarantine"}],
            "Next": "Shipped",
        },
        "Quarantine": {"Type": "Pass", "End": True},
        "Shipped": {"Type": "Pass", "End": True},
    },
}


def _unless_gone(undo, *gone: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _wait_s(ctx, want: float, reserve: float = 45.0) -> float:
    """``want`` seconds, cut to what is left of the running budget minus ``reserve``."""
    left = ctx.time_left()
    return want if left is None else max(10.0, min(want, left - reserve))



def _map_role(ctx, machine_name: str) -> str:
    """A role whose only grant lets the Distributed Map run its own child executions."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-crate-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_unless_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    base = f"arn:aws:states:{ctx.region}:{ctx.account}"
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "states:StartExecution",
         "Resource": f"{base}:stateMachine:{machine_name}"},
        {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
         "Resource": f"{base}:execution:{machine_name}/*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="map-children", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_unless_gone(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="map-children"), "NoSuchEntity"))
    return arn


def _remove_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine, then read until it is gone so its role outlives its children."""
    started = time.monotonic()
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + _wait_s(ctx, _DELETE_WAIT_S, reserve=5.0)
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the state machine still read back {time.monotonic() - started:.0f} s after its delete")
        time.sleep(2)


def _create_machine(ctx, sfn, name: str, definition: dict, role_arn: str) -> str:
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
            break
        except ClientError as exc:
            # A just-created role can be refused until IAM propagates it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_unless_gone(lambda: _remove_machine(ctx, sfn, arn),
                                "StateMachineDoesNotExist"))
    return arn


def _halt(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _run_to_end(ctx, sfn, machine: str, payload: dict) -> dict:
    arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(payload))["executionArn"]
    ctx.on_cleanup(_unless_gone(lambda a=arn: _halt(sfn, a), "ExecutionDoesNotExist"))
    deadline = time.monotonic() + _wait_s(ctx, _RUN_WAIT_S)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] in _FINAL:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} when the wait ran out")
        time.sleep(2)

def _run_when_role_ready(ctx, sfn, machine: str, payload: dict) -> dict:
    """The first run, repeated only while Step Functions cannot yet assume the new role."""
    for attempt in range(6):
        desc = _run_to_end(ctx, sfn, machine, payload)
        unassumable = desc["status"] == "FAILED" and "failed to assume the provided role" in (
            desc.get("cause") or "")
        if not unassumable or attempt == 5:
            return desc
        time.sleep(min(2 ** (attempt + 2), 20))
    raise AssertionError("unreachable")


def _only_map_run(sfn, execution_arn: str) -> dict:
    runs = [r for page in sfn.get_paginator("list_map_runs").paginate(executionArn=execution_arn)
            for r in page["mapRuns"]]
    assert len(runs) == 1, f"expected one map run for the execution, found {len(runs)}"
    return sfn.describe_map_run(mapRunArn=runs[0]["mapRunArn"])


def _entered(sfn, arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return [e["stateEnteredEventDetails"]["name"] for page in pages for e in page["events"]
            if "stateEnteredEventDetails" in e]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A Distributed Map whose failed share (1 of 4 items, 25 percent) equals
    ToleratedFailurePercentagePath 25 succeeds; at 24 the Map raises States.ExceedToleratedFailureThreshold, which the
    Map's Catch naming it records at its ResultPath.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/state-map-distributed.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions")
    name = ctx.unique_name("sim2real-crate-sm-")
    role_arn = _map_role(ctx, name)
    machine = _create_machine(ctx, sfn, name, _DEFINITION, role_arn)

    at_limit = _run_when_role_ready(ctx, sfn, machine, {"tolerance": 25, "crates": _CRATES})
    assert at_limit["status"] == "SUCCEEDED", (
        f"25 percent failed at a 25 percent tolerance should succeed, got "
        f"{at_limit['status']!r} error={at_limit.get('error')!r} cause={at_limit.get('cause')!r}")
    assert json.loads(at_limit["output"]) == {"tolerance": 25, "crates": _CRATES}, (
        f"the Map with a null ResultPath should pass its input on, got {at_limit['output']!r}")
    assert _entered(sfn, at_limit["executionArn"])[-1] == "Shipped", "Shipped was not the last state"
    run_at = _only_map_run(sfn, at_limit["executionArn"])
    assert run_at["status"] == "SUCCEEDED", f"the map run read {run_at['status']!r}"
    assert run_at["toleratedFailurePercentage"] == 25.0, (
        f"the map run's tolerance read {run_at['toleratedFailurePercentage']!r}")
    counts = run_at["itemCounts"]
    assert (counts["total"], counts["succeeded"], counts["failed"]) == (4, 3, 1), (
        f"item counts were {counts!r}")

    past = _run_to_end(ctx, sfn, machine, {"tolerance": 24, "crates": _CRATES})
    assert past["status"] == "SUCCEEDED", (
        f"the Catch naming {_THRESHOLD} should handle the Map, got {past['status']!r} "
        f"error={past.get('error')!r} cause={past.get('cause')!r}")
    overflow = json.loads(past["output"]).get("overflow")
    assert isinstance(overflow, dict) and overflow.get("Error") == _THRESHOLD, (
        f"the catcher's ResultPath held {overflow!r}")
    assert overflow.get("Cause") == "The specified tolerated failure threshold was exceeded", (
        f"the recorded cause was {overflow.get('Cause')!r}")
    entered = _entered(sfn, past["executionArn"])
    assert entered[-1] == "Quarantine" and "Shipped" not in entered, f"states entered {entered!r}"
    run_past = _only_map_run(sfn, past["executionArn"])
    assert run_past["status"] == "FAILED", f"the map run past its tolerance read {run_past['status']!r}"
    assert run_past["toleratedFailurePercentage"] == 24.0, (
        f"the map run's tolerance read {run_past['toleratedFailurePercentage']!r}")
    # The run stops once the threshold is passed, so how many sound crates ran before it varies;
    # the one cracked crate is the only failure, and every item is counted in exactly one state.
    counts = run_past["itemCounts"]
    settled = sum(counts[k] for k in ("succeeded", "failed", "pending", "aborted"))
    assert (counts["total"], counts["failed"], counts["running"], counts["timedOut"], settled) == (
        4, 1, 0, 0, 4), f"item counts past the tolerance were {counts!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
