"""distributed-map-failure-percentage-path-above-100-rejected-at-run-time."""
from __future__ import annotations

import json
import time
from concurrent.futures import ThreadPoolExecutor

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "distributed-map-failure-percentage-path-above-100-rejected-at-run-time"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_EXPECTED_ERROR = "States.Runtime"
_EXPECTED_CAUSE = (
    "An error occurred while executing the state 'Calibrate' (entered at the event id #2). "
    "ToleratedFailurePercentage must be between 0 and 100."
)
# Every reading in the batch is out of range, so only a 100 percent tolerance lets the Map pass.
_READINGS = [{"sensor": "s-1", "value": 900}, {"sensor": "s-2", "value": 950}]

_MACHINE = {
    "StartAt": "Calibrate",
    "States": {
        "Calibrate": {
            "Type": "Map",
            "ItemsPath": "$.readings",
            "ToleratedFailurePercentagePath": "$.tolerance",
            "ItemProcessor": {
                "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "EXPRESS"},
                "StartAt": "InRange",
                "States": {
                    "InRange": {
                        "Type": "Choice",
                        "Choices": [{"Variable": "$.value", "NumericGreaterThan": 500,
                                     "Next": "OutOfRange"}],
                        "Default": "Keep",
                    },
                    "OutOfRange": {"Type": "Fail", "Error": "Reading.OutOfRange",
                                   "Cause": "value above 500"},
                    "Keep": {"Type": "Pass", "End": True},
                },
            },
            "ResultPath": "$.calibrated",
            "End": True,
        }
    },
}


def _swallow_missing(action, *missing: str):
    """Cleanup wrapper: ``missing`` codes mean already gone, anything else raises."""

    def call() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _make_role(ctx, iam, machine: str) -> str:
    """The execution role: start and read this machine's child executions, nothing else."""
    role = ctx.unique_name("sim2real-sfn-pctpath-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
         "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_swallow_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    root = f"arn:aws:states:{ctx.region}:{ctx.account}"
    allow = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "states:StartExecution",
         "Resource": f"{root}:stateMachine:{machine}"},
        {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
         "Resource": [f"{root}:execution:{machine}:*", f"{root}:execution:{machine}/*"]},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="calibrate", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_swallow_missing(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="calibrate"), "NoSuchEntity"))
    return arn


def _remove(sfn, arn: str) -> None:
    """Delete the machine and wait for DELETING or not-found, so the role goes after it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    for _ in range(30):
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(1.0)
    raise AssertionError("DeleteStateMachine left the machine ACTIVE for 30 s")


def _stop(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _outcome(ctx, sfn, arn: str) -> dict:
    """The execution's description once it has left RUNNING, polled within the budget."""
    left = ctx.time_left()
    stop_at = time.monotonic() + (180.0 if left is None else max(30.0, min(180.0, left - 60.0)))
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > stop_at:
            raise AssertionError("the execution was still RUNNING at its deadline")
        time.sleep(2.0)


def _map_runs(sfn, arn: str) -> list[dict]:
    return [r for page in sfn.get_paginator("list_map_runs").paginate(executionArn=arn)
            for r in page["mapRuns"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A ToleratedFailurePercentagePath resolving to 101 fails the execution before any Map Run
    starts, while the same machine given 100 tolerates every item failing and succeeds.
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-pctpath-")
    role_arn = _make_role(ctx, iam, name)
    time.sleep(10)  # fixed-wait: IAM role propagation exposes no condition to poll

    machine = None
    for attempt in range(1, 11):
        try:
            machine = sfn.create_state_machine(
                name=name, definition=json.dumps(_MACHINE), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 10:
                raise
            time.sleep(min(10.0, 2.0 * attempt))
    ctx.on_cleanup(_swallow_missing(lambda: _remove(sfn, machine), "StateMachineDoesNotExist"))

    arns = {}
    for tolerance in (100, 101):
        arn = sfn.start_execution(
            stateMachineArn=machine,
            input=json.dumps({"batch": "b-4", "tolerance": tolerance, "readings": _READINGS}),
        )["executionArn"]
        ctx.on_cleanup(_swallow_missing(lambda a=arn: _stop(sfn, a), "ExecutionDoesNotExist"))
        arns[tolerance] = arn
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = dict(zip(arns, pool.map(lambda a: _outcome(ctx, sfn, a), arns.values())))

    at = results[100]
    assert at["status"] == "SUCCEEDED", (
        f"a resolved tolerance of 100 should let every item fail and still succeed, got "
        f"{at['status']!r} error={at.get('error')!r} cause={at.get('cause')!r}"
    )
    at_runs = _map_runs(sfn, at["executionArn"])
    assert len(at_runs) == 1, f"the tolerance of 100 should start one Map Run, got {len(at_runs)}"
    detail = sfn.describe_map_run(mapRunArn=at_runs[0]["mapRunArn"])
    assert (detail["status"], detail["toleratedFailurePercentage"],
            detail["itemCounts"]["failed"]) == ("SUCCEEDED", 100.0, len(_READINGS)), (
        f"the Map Run should be SUCCEEDED at 100.0% with all {len(_READINGS)} items failed, got "
        f"status={detail['status']!r} toleratedFailurePercentage="
        f"{detail['toleratedFailurePercentage']!r} itemCounts={detail['itemCounts']!r}"
    )

    past = results[101]
    assert (past["status"], past.get("error"), past.get("cause")) == (
        "FAILED", _EXPECTED_ERROR, _EXPECTED_CAUSE), (
        f"a resolved tolerance of 101 should fail the execution with {_EXPECTED_ERROR!r}, got "
        f"status={past['status']!r} error={past.get('error')!r} cause={past.get('cause')!r}"
    )
    past_runs = _map_runs(sfn, past["executionArn"])
    assert past_runs == [], f"no Map Run may start for a tolerance of 101, got {len(past_runs)}"
    kinds = [e["type"] for page in sfn.get_paginator("get_execution_history").paginate(
        executionArn=past["executionArn"]) for e in page["events"]]
    assert "MapRunStarted" not in kinds and kinds[-1] == "ExecutionFailed", (
        f"the history should end ExecutionFailed with no MapRunStarted: {kinds!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
