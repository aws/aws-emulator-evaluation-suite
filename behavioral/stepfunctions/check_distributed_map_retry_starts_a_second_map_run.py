"""distributed-map-retry-starts-a-second-map-run."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "distributed-map-retry-starts-a-second-map-run"
GROUP = "map-run"
SERVICES = ["stepfunctions"]

_ITEMS = [{"part": "north"}, {"part": "south"}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, want_s: float) -> float:
    left = ctx.time_left()
    cap = want_s if left is None else max(5.0, min(want_s, left - 30.0))
    return time.monotonic() + cap


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _drop_machine(ctx, sfn, arn: str) -> None:
    """Delete the state machine once none of its executions is open, so nothing still runs on its role."""
    running = [
        e["executionArn"]
        for page in sfn.get_paginator("list_executions").paginate(
            stateMachineArn=arn, statusFilter="RUNNING")
        for e in page["executions"]
    ]
    if running:
        raise AssertionError(f"{len(running)} execution(s) still open before the state machine delete")
    sfn.delete_state_machine(stateMachineArn=arn)
    until = _deadline(ctx, 30.0)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING" and time.monotonic() > until:
            return
        if status != "DELETING":
            raise AssertionError(f"state machine reads {status!r} after its delete")
        time.sleep(2)


def _create_machine(sfn, name: str, definition: str, role_arn: str) -> str:
    """CreateStateMachine, retried while the new role's trust is not yet visible to the service."""
    delay = 2.0
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _run_once(ctx, sfn, machine_arn: str, name: str, partition: str):
    """Start one execution, register its stop, and poll it to a terminal status."""
    execution_arn = sfn.start_execution(stateMachineArn=machine_arn,
                                        input=json.dumps({"items": _ITEMS}))["executionArn"]
    assert re.fullmatch(
        rf"arn:{partition}:states:{re.escape(ctx.region)}:{ctx.account}:execution:"
        rf"{re.escape(name)}:[0-9a-f-]{{36}}", execution_arn,
    ), f"executionArn has an unexpected form: {execution_arn!r}"
    ctx.on_cleanup(_teardown(
        lambda a=execution_arn: sfn.stop_execution(executionArn=a), "ExecutionDoesNotExist"))
    until = _deadline(ctx, 240.0)
    while True:
        described = sfn.describe_execution(executionArn=execution_arn)
        if described["status"] != "RUNNING":
            return execution_arn, described
        if time.monotonic() > until:
            raise AssertionError("the parent execution was still RUNNING at its deadline")
        time.sleep(2)


def _run_until_role_is_usable(ctx, sfn, machine_arn: str, name: str, partition: str):
    """Run the workflow, starting a fresh execution while the new role cannot yet be assumed.

    IAM exposes no readiness signal for a new role's trust, so its first use is retried, bounded.
    """
    delay = 2.0
    for attempt in range(6):
        execution_arn, described = _run_once(ctx, sfn, machine_arn, name, partition)
        propagating = "failed to assume the provided role" in (described.get("cause") or "")
        if not propagating or attempt == 5:
            return execution_arn, described
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A Distributed Map whose Retry fires runs a new Map Run for the retry: two Map Runs, each
    failed on every item, both listed for the one parent execution and both in its history.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/state-map-distributed.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    name = ctx.unique_name("sim2real-mapretry-")
    machine_arn = f"arn:{partition}:states:{ctx.region}:{ctx.account}:stateMachine:{name}"
    executions = f"arn:{partition}:states:{ctx.region}:{ctx.account}:execution:{name}/*"

    role = ctx.unique_name("sim2real-mapretry-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: _drop_role(iam, r), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="child-runs",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "states:StartExecution", "Resource": machine_arn},
                {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
                 "Resource": executions},
            ],
        }),
    )

    definition = json.dumps({
        "StartAt": "Fan",
        "States": {
            "Fan": {
                "Type": "Map",
                "Label": "Fan",
                "ItemsPath": "$.items",
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "STANDARD"},
                    "StartAt": "Refuse",
                    "States": {"Refuse": {"Type": "Fail", "Error": "ItemRefused",
                                          "Cause": "every item is refused"}},
                },
                "Retry": [{"ErrorEquals": ["States.ALL"], "MaxAttempts": 1,
                           "IntervalSeconds": 1}],
                "End": True,
            }
        },
    })
    created = _create_machine(sfn, name, definition, role_arn)
    ctx.on_cleanup(_teardown(lambda a=created: _drop_machine(ctx, sfn, a),
                             "StateMachineDoesNotExist"))
    assert created == machine_arn, f"CreateStateMachine returned {created!r}, expected {machine_arn!r}"

    execution_arn, described = _run_until_role_is_usable(ctx, sfn, machine_arn, name, partition)
    assert described["status"] == "FAILED", f"parent ended {described['status']!r}, expected FAILED"
    assert described.get("error") == "States.ExceedToleratedFailureThreshold", (
        f"parent failed with {described.get('error')!r} ({described.get('cause')!r}), "
        "expected States.ExceedToleratedFailureThreshold"
    )

    until = _deadline(ctx, 60.0)
    while True:
        listed = [
            r["mapRunArn"]
            for page in sfn.get_paginator("list_map_runs").paginate(executionArn=execution_arn)
            for r in page["mapRuns"]
        ]
        if len(listed) >= 2 or time.monotonic() > until:
            break
        time.sleep(2)
    assert len(listed) == 2 and len(set(listed)) == 2, (
        f"expected two distinct Map Runs (first attempt and its retry), got {len(listed)}: {listed!r}"
    )

    run_form = (rf"arn:{partition}:states:{re.escape(ctx.region)}:{ctx.account}:mapRun:"
                rf"{re.escape(name)}/Fan:[0-9a-f-]{{36}}")
    for map_run_arn in listed:
        assert re.fullmatch(run_form, map_run_arn), f"mapRunArn has an unexpected form: {map_run_arn!r}"
        run_desc = sfn.describe_map_run(mapRunArn=map_run_arn)
        assert run_desc["mapRunArn"] == map_run_arn, (
            f"DescribeMapRun echoed {run_desc['mapRunArn']!r} for {map_run_arn!r}"
        )
        assert run_desc["executionArn"] == execution_arn, (
            f"Map Run names parent {run_desc['executionArn']!r}, expected {execution_arn!r}"
        )
        assert run_desc["status"] == "FAILED", f"Map Run status {run_desc['status']!r}, expected FAILED"
        items = run_desc["itemCounts"]
        assert (items["total"], items["failed"], items["succeeded"]) == (len(_ITEMS), len(_ITEMS), 0), (
            f"Map Run item counts {items!r}, expected all {len(_ITEMS)} failed"
        )
        children = run_desc["executionCounts"]
        assert (children["failed"], children["succeeded"]) == (len(_ITEMS), 0), (
            f"Map Run child execution counts {children!r}, expected {len(_ITEMS)} failed"
        )
        assert run_desc["toleratedFailureCount"] == 0, (
            f"toleratedFailureCount {run_desc['toleratedFailureCount']!r}, expected the default 0"
        )
        assert run_desc.get("redriveCount") == 0 and run_desc.get("redriveDate") is None, (
            f"a Map Run never redriven reported redriveCount {run_desc.get('redriveCount')!r} "
            f"and redriveDate {run_desc.get('redriveDate')!r}"
        )

    history = [
        e["type"]
        for page in sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
        for e in page["events"]
    ]
    assert history.count("MapRunStarted") == 2 and history.count("MapRunFailed") == 2, (
        f"history holds {history.count('MapRunStarted')} MapRunStarted and "
        f"{history.count('MapRunFailed')} MapRunFailed events, expected 2 of each"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
