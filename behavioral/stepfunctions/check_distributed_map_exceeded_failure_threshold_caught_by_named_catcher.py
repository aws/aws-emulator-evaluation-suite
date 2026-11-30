"""distributed-map-exceeded-failure-threshold-caught-by-named-catcher."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "distributed-map-exceeded-failure-threshold-caught-by-named-catcher"
GROUP = "distributed_map"
SERVICES = ["stepfunctions"]

_ERROR = "States.ExceedToleratedFailureThreshold"
# A deleted state machine reads DELETING while its child executions drain.
_DELETE_WAIT_S = 360.0
_PARCELS = [{"id": "p-1", "intact": True}, {"id": "p-2", "intact": False}]

_DEFINITION = {
    "StartAt": "Sort",
    "States": {
        "Sort": {
            "Type": "Map",
            "Label": "parcels",
            "ItemsPath": "$.parcels",
            "ToleratedFailureCountPath": "$.tolerance",
            "ItemProcessor": {
                "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "STANDARD"},
                "StartAt": "Inspect",
                "States": {
                    "Inspect": {
                        "Type": "Choice",
                        "Choices": [{"Variable": "$.intact", "BooleanEquals": True, "Next": "Accept"}],
                        "Default": "Reject",
                    },
                    "Accept": {"Type": "Pass", "End": True},
                    "Reject": {"Type": "Fail", "Error": "ParcelDamaged", "Cause": "the parcel arrived damaged"},
                },
            },
            "ResultPath": "$.sorted",
            "Catch": [
                {"ErrorEquals": ["States.Timeout"], "Next": "Unexpected"},
                {"ErrorEquals": [_ERROR], "ResultPath": "$.caught", "Next": "Recovered"},
            ],
            "Next": "Done",
        },
        "Done": {"Type": "Pass", "End": True},
        "Recovered": {"Type": "Pass", "End": True},
        "Unexpected": {"Type": "Fail", "Error": "WrongCatcher"},
    },
}


def _allow(ctx, reserve_s: float, floor_s: float) -> float:
    """A wait's length: the runner's remaining time minus a reserve, never under the floor."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    return max(floor_s, left - reserve_s)


def _tolerant(fn, *gone: str):
    """Run a teardown, treating only the given not-found codes as already deleted."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _retire_machine(ctx, sfn, arn: str) -> None:
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + min(_DELETE_WAIT_S, _allow(ctx, 5.0, 10.0))
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the state machine had not finished deleting")
        time.sleep(2)


def _abort(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _run_to_end(ctx, sfn, sm_arn: str, tolerance: int) -> tuple:
    arn = sfn.start_execution(
        stateMachineArn=sm_arn, input=json.dumps({"tolerance": tolerance, "parcels": _PARCELS})
    )["executionArn"]
    ctx.on_cleanup(_tolerant(lambda a=arn: _abort(sfn, a), "ExecutionDoesNotExist"))
    deadline = time.monotonic() + _allow(ctx, 60.0, 30.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return arn, desc
        if time.monotonic() > deadline:
            raise AssertionError(f"the execution at tolerance {tolerance} did not finish")
        time.sleep(2)


def _sort(ctx, sfn, sm_arn: str, tolerance: int) -> tuple:
    """Run the machine over the parcels; return the execution and its one map run."""
    for attempt in range(6):
        arn, desc = _run_to_end(ctx, sfn, sm_arn, tolerance)
        # A new role may not be assumable for the map's children yet: IAM propagation only.
        unassumable = desc["status"] == "FAILED" and (
            "failed to assume the provided role" in (desc.get("cause") or ""))
        if not unassumable or attempt == 5:
            break
        time.sleep(min(2 ** (attempt + 1), 15))
    runs = [r for page in sfn.get_paginator("list_map_runs").paginate(executionArn=arn)
            for r in page["mapRuns"]]
    assert len(runs) == 1, f"expected one map run for the execution, found {len(runs)}"
    return desc, sfn.describe_map_run(mapRunArn=runs[0]["mapRunArn"])


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Distributed Map whose failed items exceed ToleratedFailureCount raises
    States.ExceedToleratedFailureThreshold, which the Map's catcher naming it catches.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/state-map-distributed.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/iam-policies-eg-dist-map.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    sm_name = ctx.unique_name("sim2real-thresh-sm-")
    role_name = ctx.unique_name("sim2real-thresh-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_tolerant(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    prefix = f"arn:aws:states:{ctx.region}:{ctx.account}"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["states:StartExecution"],
             "Resource": [f"{prefix}:stateMachine:{sm_name}"]},
            {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
             "Resource": [f"{prefix}:execution:{sm_name}/*", f"{prefix}:execution:{sm_name}:*"]},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="children", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_tolerant(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="children"),
                             "NoSuchEntity"))

    for attempt in range(10):
        try:
            sm_arn = sfn.create_state_machine(
                name=sm_name, definition=json.dumps(_DEFINITION), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A role created moments ago is not yet assumable by Step Functions.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_tolerant(lambda: _retire_machine(ctx, sfn, sm_arn), "StateMachineDoesNotExist"))

    # The legal neighbour: one tolerated failure keeps the Map within its threshold.
    ok, ok_run = _sort(ctx, sfn, sm_arn, 1)
    assert ok["status"] == "SUCCEEDED", (
        f"at tolerance 1 the execution ended {ok['status']!r}: {ok.get('error')!r} "
        f"{(ok.get('cause') or '')[:200]!r}"
    )
    assert "caught" not in json.loads(ok["output"]), (
        f"within the threshold no catcher may run; output was {ok['output']!r}"
    )
    counts = ok_run["itemCounts"]
    assert (ok_run["status"], counts["succeeded"], counts["failed"]) == ("SUCCEEDED", 1, 1), (
        f"at tolerance 1 the map run was {ok_run['status']!r} with counts {counts!r}"
    )

    bad, bad_run = _sort(ctx, sfn, sm_arn, 0)
    assert bad["status"] == "SUCCEEDED", (
        f"a caught {_ERROR} must let the execution succeed; it ended {bad['status']!r} "
        f"with {bad.get('error')!r}: {(bad.get('cause') or '')[:200]!r}"
    )
    caught = json.loads(bad["output"]).get("caught")
    assert isinstance(caught, dict) and caught.get("Error") == _ERROR, (
        f"the named catcher's ResultPath must hold Error {_ERROR!r}; got {caught!r}"
    )
    assert bad_run["status"] == "FAILED" and bad_run["toleratedFailureCount"] == 0, (
        f"the exceeded map run read {bad_run['status']!r} at tolerance "
        f"{bad_run.get('toleratedFailureCount')!r}"
    )
    assert bad_run["itemCounts"]["failed"] == 1, (
        f"exactly the damaged parcel fails; map run counts were {bad_run['itemCounts']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
