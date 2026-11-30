"""distributed-map-zero-tolerance-records-map-run-failed-in-parent-history."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "distributed-map-zero-tolerance-records-map-run-failed-in-parent-history"
GROUP = "distributed-map"
SERVICES = ["stepfunctions"]

_THRESHOLD_ERROR = "States.ExceedToleratedFailureThreshold"

_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def _definition():
    """A Distributed Map over the input's items, one child at a time, tolerating no failure."""
    child = {
        "StartAt": "Judge",
        "States": {
            "Judge": {
                "Type": "Choice",
                "Choices": [{"Variable": "$.good", "BooleanEquals": False, "Next": "Reject"}],
                "Default": "Accept",
            },
            "Reject": {"Type": "Fail", "Error": "Item.Bad", "Cause": "item marked bad"},
            "Accept": {"Type": "Pass", "End": True},
        },
    }
    return {
        "StartAt": "Fan",
        "States": {
            "Fan": {
                "Type": "Map",
                "ItemsPath": "$.items",
                "MaxConcurrency": 1,
                "ToleratedFailurePercentage": 0,
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "EXPRESS"},
                    **child,
                },
                "End": True,
            }
        },
    }


def _ignore_missing(undo, *codes):
    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _drop_machine(sfn, arn):
    """Delete, then read until the machine is gone or marked DELETING, which starts no new run."""
    sfn.delete_state_machine(stateMachineArn=arn)
    for _ in range(20):
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        time.sleep(1.5)
    raise AssertionError(f"the state machine still reads {status!r} 30 s after its delete")


def _settled_map_run(sfn, map_run_arn, budget_s=90.0):
    """A Map Run can outlive its parent briefly; read until it leaves RUNNING."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = sfn.describe_map_run(mapRunArn=map_run_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"Map Run still RUNNING after {budget_s} s: {desc['itemCounts']!r}")
        time.sleep(1.5)


def _finish(sfn, arn, budget_s=120.0):
    deadline = time.monotonic() + budget_s
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {budget_s} s")
        time.sleep(1.5)


def _events(sfn, arn):
    out, kwargs = [], {"executionArn": arn, "maxResults": 200}
    while True:
        page = sfn.get_execution_history(**kwargs)
        out.extend(page["events"])
        if not page.get("nextToken"):
            return out
        kwargs["nextToken"] = page["nextToken"]


def _map_run_of(events):
    started = [e for e in events if e["type"] == "MapRunStarted"]
    assert len(started) == 1, f"expected one MapRunStarted event, saw types {[e['type'] for e in events]!r}"
    return started[0]["mapRunStartedEventDetails"]["mapRunArn"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With ToleratedFailurePercentage 0, one failing child ends the Map Run FAILED: the parent
    history records MapRunFailed with States.ExceedToleratedFailureThreshold, an all-good run does not.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/state-map-distributed.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    name = ctx.unique_name("sim2real-dmrf-sm-")
    machine_arn = f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{name}"
    role = ctx.unique_name("sim2real-dmrf-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    # The Map state starts its children as executions of this same state machine.
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "states:StartExecution", "Resource": machine_arn},
            {
                "Effect": "Allow",
                "Action": ["states:DescribeExecution", "states:StopExecution"],
                "Resource": f"arn:aws:states:{ctx.region}:{ctx.account}:execution:{name}/*",
            },
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="children", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(
        _ignore_missing(lambda: iam.delete_role_policy(RoleName=role, PolicyName="children"), "NoSuchEntity")
    )

    pause = 1.0
    for attempt in range(10):
        try:
            created = sfn.create_state_machine(
                name=name,
                definition=json.dumps(_definition()),
                roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A just-created role is not assumable by the service for a few seconds.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 10.0)
    ctx.on_cleanup(_ignore_missing(lambda: _drop_machine(sfn, created), "StateMachineDoesNotExist"))
    assert created == machine_arn, f"CreateStateMachine returned an ARN of another form: {created!r}"

    def launch(label, items):
        arn = sfn.start_execution(
            stateMachineArn=machine_arn,
            name=ctx.unique_name(f"sim2real-dmrf-{label}-"),
            input=json.dumps({"items": items}),
        )["executionArn"]
        ctx.on_cleanup(
            _ignore_missing(lambda a=arn: sfn.stop_execution(executionArn=a), "ExecutionDoesNotExist")
        )
        desc = _finish(sfn, arn)
        events = _events(sfn, arn)
        return desc, events, _settled_map_run(sfn, _map_run_of(events))

    # The Map Run assumes the new role itself, and IAM exposes no signal that it can: the all-good
    # run is retried, a bounded number of times, while that assumption is still refused.
    time.sleep(15)  # fixed-wait: IAM propagation, with the bounded retry below
    pause = 5.0
    for attempt in range(5):
        clean = launch(f"clean{attempt}", [{"good": True}, {"good": True}])
        if "failed to assume the provided role" not in (clean[0].get("cause") or "") or attempt == 4:
            break
        time.sleep(pause)
        pause *= 2
    outcomes = {"clean": clean, "mixed": launch("mixed", [{"good": True}, {"good": False}])}

    desc, events, run_desc = outcomes["mixed"]
    types = [e["type"] for e in events]
    assert desc["status"] == "FAILED", f"the run with a bad item ended {desc['status']!r}"
    assert desc.get("error") == _THRESHOLD_ERROR, (
        f"the run with a bad item failed with {desc.get('error')!r} ({desc.get('cause')!r}), "
        f"expected {_THRESHOLD_ERROR!r}"
    )
    failed = [e for e in events if e["type"] == "MapRunFailed"]
    assert len(failed) == 1, f"expected one MapRunFailed event in the parent history, saw {types!r}"
    assert failed[0]["mapRunFailedEventDetails"].get("error") == _THRESHOLD_ERROR, (
        f"MapRunFailed carries {failed[0]['mapRunFailedEventDetails']!r}"
    )
    assert "MapRunSucceeded" not in types, f"a failed Map Run also recorded MapRunSucceeded: {types!r}"
    assert types.index("MapRunStarted") < types.index("MapRunFailed") < types.index("ExecutionFailed"), (
        f"MapRunFailed must sit between MapRunStarted and ExecutionFailed: {types!r}"
    )
    assert run_desc["status"] == "FAILED", f"DescribeMapRun reports {run_desc['status']!r}"
    counts = run_desc["itemCounts"]
    assert (counts["total"], counts["succeeded"], counts["failed"]) == (2, 1, 1), (
        f"one child at a time over [good, bad] gives 1 succeeded and 1 failed of 2: {counts!r}"
    )

    desc, events, run_desc = outcomes["clean"]
    types = [e["type"] for e in events]
    assert desc["status"] == "SUCCEEDED", (
        f"the all-good run ended {desc['status']!r} {desc.get('error')!r} {desc.get('cause')!r}"
    )
    assert "MapRunSucceeded" in types and "MapRunFailed" not in types, (
        f"the all-good run's history should close its Map Run with MapRunSucceeded: {types!r}"
    )
    assert run_desc["status"] == "SUCCEEDED", f"the all-good Map Run reports {run_desc['status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
