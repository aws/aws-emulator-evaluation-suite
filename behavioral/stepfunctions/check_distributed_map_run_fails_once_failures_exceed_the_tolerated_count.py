"""distributed-map-run-fails-once-failures-exceed-the-tolerated-count."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "distributed-map-run-fails-once-failures-exceed-the-tolerated-count"
GROUP = "map-runs"
SERVICES = ["stepfunctions"]

_THRESHOLD_ERROR = "States.ExceedToleratedFailureThreshold"
_THRESHOLD_CAUSE = "The specified tolerated failure threshold was exceeded"
# One item the child workflow accepts and one it fails on purpose.
_ITEMS = [{"ok": True, "n": 1}, {"ok": False, "n": 2}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _definition() -> dict:
    return {
        "StartAt": "FanOut",
        "States": {
            "FanOut": {
                "Type": "Map",
                "ItemsPath": "$.items",
                "ToleratedFailureCountPath": "$.tolerate",
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "STANDARD"},
                    "StartAt": "Judge",
                    "States": {
                        "Judge": {
                            "Type": "Choice",
                            "Choices": [
                                {"Variable": "$.ok", "BooleanEquals": True, "Next": "Keep"}
                            ],
                            "Default": "Drop",
                        },
                        "Keep": {"Type": "Succeed"},
                        "Drop": {"Type": "Fail", "Error": "Item.Refused", "Cause": "item not ok"},
                    },
                },
                "End": True,
            }
        },
    }


def _role(ctx, machine_name: str) -> str:
    """An execution role that may start, read and stop the machine's own child executions."""
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    base = f"arn:{partition}:states:{ctx.region}:{ctx.account}"
    name = ctx.unique_name("sim2real-sfn-dmap-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "states.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "states:StartExecution",
                "Resource": f"{base}:stateMachine:{machine_name}",
            },
            {
                "Effect": "Allow",
                "Action": ["states:DescribeExecution", "states:StopExecution"],
                "Resource": f"{base}:execution:{machine_name}/*",
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="children", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="children"), "NoSuchEntity"
        )
    )
    return arn


def _gone(sfn, arn: str, budget_s: float = 50) -> None:
    """DeleteStateMachine, then poll until it no longer describes, so the role outlives it."""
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
            raise AssertionError(f"state machine still described {budget_s} s after its delete")
        time.sleep(2)


def _execute(ctx, sfn, machine_arn: str, tolerate: int) -> tuple[str, dict]:
    arn = sfn.start_execution(
        stateMachineArn=machine_arn, input=json.dumps({"items": _ITEMS, "tolerate": tolerate})
    )["executionArn"]
    ctx.on_cleanup(
        _teardown(lambda: sfn.stop_execution(executionArn=arn), "ExecutionDoesNotExist")
    )
    deadline = time.monotonic() + min(240, max(30, ctx.time_left() - 90))
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return arn, desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution tolerate={tolerate!r} still RUNNING at its deadline")
        time.sleep(2)


def _events(sfn, arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return [event for page in pages for event in page["events"]]


def _map_run(sfn, events: list) -> dict:
    started = [e for e in events if e["type"] == "MapRunStarted"]
    assert len(started) == 1, f"expected one MapRunStarted event, got {len(started)}"
    return sfn.describe_map_run(mapRunArn=started[0]["mapRunStartedEventDetails"]["mapRunArn"])


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """With one of two child workflows failing, a Distributed Map tolerating one failure succeeds,
    while one tolerating none fails its Map Run: history reports MapRunFailed with error
    States.ExceedToleratedFailureThreshold and DescribeMapRun counts the one failed item.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/state-map-distributed.html
    """
    sfn = ctx.client("stepfunctions")
    machine_name = ctx.unique_name("sim2real-sfn-dmap-")
    role_arn = _role(ctx, machine_name)
    # IAM exposes no signal that an inline policy is effective; the create retry below covers
    # the trust half, this short pause the permission half.  # fixed-wait: IAM propagation
    time.sleep(10)
    for attempt in range(10):
        try:
            machine_arn = sfn.create_state_machine(
                name=machine_name,
                definition=json.dumps(_definition()),
                roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda: _gone(sfn, machine_arn))

    # Legal neighbour: the same items with one failure tolerated.
    tolerant_arn, tolerant = _execute(ctx, sfn, machine_arn, tolerate=1)
    assert tolerant["status"] == "SUCCEEDED", (
        f"tolerating one failure, the run ended {tolerant['status']!r} "
        f"{tolerant.get('error')!r} {tolerant.get('cause')!r}"
    )
    tolerant_run = _map_run(sfn, _events(sfn, tolerant_arn))
    counts = tolerant_run["itemCounts"]
    assert (tolerant_run["status"], counts["succeeded"], counts["failed"], counts["total"]) == (
        "SUCCEEDED", 1, 1, 2
    ), f"the tolerant Map Run was {tolerant_run['status']!r} with item counts {counts!r}"

    strict_arn, strict = _execute(ctx, sfn, machine_arn, tolerate=0)
    assert (strict["status"], strict.get("error")) == ("FAILED", _THRESHOLD_ERROR), (
        f"tolerating no failure, the run ended {strict['status']!r} with error "
        f"{strict.get('error')!r}, expected FAILED {_THRESHOLD_ERROR!r}"
    )
    events = _events(sfn, strict_arn)
    failed = [e for e in events if e["type"] == "MapRunFailed"]
    assert len(failed) == 1, (
        f"expected one MapRunFailed event, history was {[e['type'] for e in events]!r}"
    )
    details = failed[0].get("mapRunFailedEventDetails")
    expected = {"error": _THRESHOLD_ERROR, "cause": _THRESHOLD_CAUSE}
    assert details == expected, f"mapRunFailedEventDetails was {details!r}, expected {expected!r}"
    strict_run = _map_run(sfn, events)
    assert (strict_run["status"], strict_run["itemCounts"]["failed"]) == ("FAILED", 1), (
        f"the strict Map Run was {strict_run['status']!r} with {strict_run['itemCounts']!r}"
    )
    assert strict_run["toleratedFailureCount"] == 0, (
        f"DescribeMapRun reported toleratedFailureCount {strict_run['toleratedFailureCount']!r}"
    )

    _gone(sfn, machine_arn, budget_s=240)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
