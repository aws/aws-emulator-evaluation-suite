"""distributed-map-child-data-limit-exceeded-counts-as-item-failure-caught-as-threshold."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "distributed-map-child-data-limit-exceeded-counts-as-item-failure-caught-as-threshold"
GROUP = "distributed_map"
SERVICES = ["stepfunctions"]

# DeleteStateMachine returns at once; the machine reads DELETING while child executions drain.
_DELETE_WAIT_S = 600.0
_RUN_WAIT_S = 240.0
_FINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}
_LIMIT = "States.DataLimitExceeded"
_THRESHOLD = "States.ExceedToleratedFailureThreshold"
# Three copies of the 90,000-character body exceed the 262,144-byte payload quota; three of the
# 10-character body do not.
_SHEETS = [{"sheet": "thin", "body": "x" * 10}, {"sheet": "thick", "body": "x" * 90000}]
_DEFINITION = {
    "StartAt": "Print",
    "States": {
        "Print": {
            "Type": "Map",
            "ItemsPath": "$.sheets",
            "ToleratedFailureCountPath": "$.tolerance",
            "ItemProcessor": {
                "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "STANDARD"},
                "StartAt": "Triplicate",
                "States": {
                    "Triplicate": {"Type": "Pass",
                                   "Parameters": {"one.$": "$.body", "two.$": "$.body",
                                                  "three.$": "$.body"},
                                   "End": True},
                },
            },
            "ResultPath": None,
            "Catch": [
                {"ErrorEquals": [_LIMIT], "Next": "WrongCatcher"},
                {"ErrorEquals": [_THRESHOLD], "ResultPath": "$.overflow", "Next": "Reprint"},
            ],
            "Next": "Printed",
        },
        "WrongCatcher": {"Type": "Fail", "Error": "WrongCatcher", "Cause": "wrong catcher"},
        "Reprint": {"Type": "Pass", "OutputPath": "$.overflow", "End": True},
        "Printed": {"Type": "Pass", "Parameters": {"printed": True}, "End": True},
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
    name = ctx.unique_name("sim2real-sheet-role-")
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


def _children(sfn, map_run_arn: str) -> dict:
    """The map run's child executions, keyed by the sheet each one was handed."""
    found = {}
    for page in sfn.get_paginator("list_executions").paginate(mapRunArn=map_run_arn):
        for child in page["executions"]:
            desc = sfn.describe_execution(executionArn=child["executionArn"])
            found[json.loads(desc["input"])["sheet"]] = desc
    return found


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A Distributed Map child whose state output passes the payload quota fails alone with
    States.DataLimitExceeded and counts as one failed item: tolerated at a count of 1, while at 0
    the Map's Catch takes States.ExceedToleratedFailureThreshold, not the catcher naming the limit.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/service-quotas.html
    """
    sfn = ctx.client("stepfunctions")
    name = ctx.unique_name("sim2real-sheet-sm-")
    role_arn = _map_role(ctx, name)
    machine = _create_machine(ctx, sfn, name, _DEFINITION, role_arn)

    tolerated = _run_when_role_ready(ctx, sfn, machine, {"tolerance": 1, "sheets": _SHEETS})
    assert tolerated["status"] == "SUCCEEDED", (
        f"one failed child at a tolerance of 1 should succeed, got {tolerated['status']!r} "
        f"error={tolerated.get('error')!r} cause={tolerated.get('cause')!r}")
    assert json.loads(tolerated["output"]) == {"printed": True}, (
        f"the execution should end in Printed, got {tolerated['output'][:200]!r}")
    run_ok = _only_map_run(sfn, tolerated["executionArn"])
    counts = run_ok["itemCounts"]
    assert (run_ok["status"], counts["succeeded"], counts["failed"]) == ("SUCCEEDED", 1, 1), (
        f"map run {run_ok['status']!r} with item counts {counts!r}")
    kids = _children(sfn, run_ok["mapRunArn"])
    assert sorted(kids) == ["thick", "thin"], f"children were handed {sorted(kids)!r}"
    assert kids["thin"]["status"] == "SUCCEEDED", f"the thin sheet read {kids['thin']['status']!r}"
    assert (kids["thick"]["status"], kids["thick"].get("error")) == ("FAILED", _LIMIT), (
        f"the thick sheet ended {kids['thick']['status']!r} with {kids['thick'].get('error')!r}")

    strict = _run_to_end(ctx, sfn, machine, {"tolerance": 0, "sheets": _SHEETS})
    assert strict["status"] == "SUCCEEDED", (
        f"the Catch naming {_THRESHOLD} should handle the Map, got {strict['status']!r} "
        f"error={strict.get('error')!r} cause={strict.get('cause')!r}")
    assert json.loads(strict["output"]) == {
        "Error": _THRESHOLD, "Cause": "The specified tolerated failure threshold was exceeded"}, (
        f"the catcher recorded {strict['output']!r}")
    entered = _entered(sfn, strict["executionArn"])
    assert entered[-1] == "Reprint" and "WrongCatcher" not in entered, f"states entered {entered!r}"
    run_bad = _only_map_run(sfn, strict["executionArn"])
    assert run_bad["status"] == "FAILED", f"the map run at zero tolerance read {run_bad['status']!r}"
    kids = _children(sfn, run_bad["mapRunArn"])
    assert kids.get("thick", {}).get("error") == _LIMIT, (
        f"the thick sheet's child ended with {kids.get('thick', {}).get('error')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
