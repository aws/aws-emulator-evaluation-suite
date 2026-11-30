"""distributed-map-every-item-failing-past-tolerated-count-fails-the-run."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "distributed-map-every-item-failing-past-tolerated-count-fails-the-run"
GROUP = "distributed_map"
SERVICES = ["stepfunctions"]

_ITEMS = [{"sku": f"part-{n}", "broken": True} for n in range(3)]
_THRESHOLD_ERROR = "States.ExceedToleratedFailureThreshold"
_ITEM_ERROR = "Item.Refused"
_TERMINAL = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")


def _definition() -> dict:
    return {
        "StartAt": "Spread",
        "States": {
            "Spread": {
                "Type": "Map",
                "ItemsPath": "$.items",
                "MaxConcurrency": 1,
                "ToleratedFailureCountPath": "$.tolerate",
                "ItemSelector": {
                    "position.$": "$$.Map.Item.Index",
                    "entry.$": "$$.Map.Item.Value",
                },
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "STANDARD"},
                    "StartAt": "Inspect",
                    "States": {
                        "Inspect": {
                            "Type": "Choice",
                            "Choices": [{"Variable": "$.entry.broken", "BooleanEquals": True,
                                         "Next": "Refuse"}],
                            "Default": "Accept",
                        },
                        "Refuse": {"Type": "Fail", "Error": _ITEM_ERROR,
                                   "Cause": "the entry is marked broken"},
                        "Accept": {"Type": "Pass", "Parameters": {"sku.$": "$.entry.sku"},
                                   "End": True},
                    },
                },
                "End": True,
            }
        },
    }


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


def _limit(ctx, seconds: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (seconds if left is None else min(seconds, left))


def _make_role(ctx, machine_name: str) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-behav-mapall-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Description="sim2real distributed map child launcher",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    base = f"arn:aws:states:{ctx.region}:{ctx.account}"
    machine_arn = f"{base}:stateMachine:{machine_name}"
    ctx.on_cleanup(_teardown(lambda: _drop_role(ctx, iam, role, machine_arn), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "states:StartExecution",
         "Resource": machine_arn},
        {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
         "Resource": f"{base}:execution:{machine_name}/*"},
        {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
         "Resource": f"{base}:execution:{machine_name}:*"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="launch-children",
                        PolicyDocument=json.dumps(policy))
    return arn


def _drop_role(ctx, iam, role: str, machine_arn: str) -> None:
    """Delete the role only once the machine using it reads as gone; otherwise keep it and raise."""
    sfn = ctx.client("stepfunctions")
    try:
        status = sfn.describe_state_machine(stateMachineArn=machine_arn)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    else:
        raise AssertionError(f"role kept: its state machine still reads {status!r}")
    try:
        iam.delete_role_policy(RoleName=role, PolicyName="launch-children")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _drop_machine(sfn, arn: str, end: float) -> None:
    """Delete the state machine and wait until it reads as gone, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    pause = 2.0
    while time.monotonic() < end:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)
    raise AssertionError("state machine still readable when its delete wait ran out")


def _make_machine(ctx, sfn, name: str, role_arn: str) -> str:
    """Create the machine, retrying only while the new role is not yet assumable."""
    wait = 1.0
    for _ in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(_definition()), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            time.sleep(wait)
            wait = min(wait * 2, 8.0)
            continue
        ctx.on_cleanup(_teardown(lambda a=arn: _drop_machine(sfn, a, time.monotonic() + 40.0),
                                 "StateMachineDoesNotExist"))
        return arn
    raise AssertionError("the new role was never accepted by CreateStateMachine")


def _stop_if_running(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn, error="cleanup", cause="check finished")


def _finish(ctx, sfn, arn: str) -> dict:
    end = _limit(ctx, 180.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] in _TERMINAL:
            return desc
        if time.monotonic() > end:
            raise AssertionError(f"execution still {desc['status']!r} when its wait ran out")
        time.sleep(2)


def _map_run(sfn, execution_arn: str) -> str:
    runs = sfn.list_map_runs(executionArn=execution_arn)["mapRuns"]
    assert len(runs) == 1, f"expected one map run under the execution, listed {len(runs)}"
    return runs[0]["mapRunArn"]


def _launch(ctx, sfn, machine_arn: str, tolerate: int) -> tuple[dict, str]:
    """Run to a terminal state; a run that started no child is the role still propagating."""
    pause = 2.0
    for _ in range(6):
        arn = sfn.start_execution(
            stateMachineArn=machine_arn, name=ctx.unique_name("sim2real-run-"),
            input=json.dumps({"items": _ITEMS, "tolerate": tolerate}),
        )["executionArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: _stop_if_running(sfn, a), "ExecutionDoesNotExist"))
        desc = _finish(ctx, sfn, arn)
        runs = sfn.list_map_runs(executionArn=arn)["mapRuns"]
        if desc["status"] != "FAILED" or not runs:
            return desc, arn
        started = sfn.describe_map_run(mapRunArn=runs[0]["mapRunArn"])["executionCounts"]["total"]
        if started:
            return desc, arn
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("every run failed before starting a child execution")


def _children(sfn, map_run_arn: str, status: str) -> list[dict]:
    found, token = [], None
    while True:
        kwargs = {"mapRunArn": map_run_arn, "statusFilter": status}
        if token:
            kwargs["nextToken"] = token
        page = sfn.list_executions(**kwargs)
        found.extend(page["executions"])
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """With every item failing, a count path tolerating all 3 still succeeds, while one tolerating 2
    fails the run with States.ExceedToleratedFailureThreshold; DescribeMapRun answers for both runs
    with all 3 items failed and the count each run resolved.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/state-map-distributed.html
    """
    sfn = ctx.client("stepfunctions")
    machine_name = ctx.unique_name("sim2real-behav-mapall-")
    role_arn = _make_role(ctx, machine_name)
    machine_arn = _make_machine(ctx, sfn, machine_name, role_arn)
    every = list(range(len(_ITEMS)))

    for tolerate, outcome in ((len(_ITEMS), "SUCCEEDED"), (len(_ITEMS) - 1, "FAILED")):
        desc, execution_arn = _launch(ctx, sfn, machine_arn, tolerate)
        assert desc["status"] == outcome, (
            f"{len(_ITEMS)} of {len(_ITEMS)} items failing with {tolerate} tolerated ended "
            f"{desc['status']!r} ({desc.get('error')!r}), expected {outcome!r}"
        )
        if outcome == "FAILED":
            assert desc["error"] == _THRESHOLD_ERROR, (
                f"the run past its threshold failed with {desc.get('error')!r}, "
                f"expected {_THRESHOLD_ERROR!r}"
            )

        described = sfn.describe_map_run(mapRunArn=_map_run(sfn, execution_arn))
        assert described["status"] == outcome, (
            f"with {tolerate} tolerated the map run reads {described['status']!r}, "
            f"expected {outcome!r}"
        )
        assert described["toleratedFailureCount"] == tolerate, (
            f"toleratedFailureCount {described['toleratedFailureCount']!r}, expected {tolerate}"
        )
        items = described["itemCounts"]
        got = (items["total"], items["succeeded"], items["failed"], items["running"],
               items["pending"])
        assert got == (len(_ITEMS), 0, len(_ITEMS), 0, 0), (
            f"with {tolerate} tolerated itemCounts (total, succeeded, failed, running, pending) "
            f"read {got!r}"
        )

        failed = _children(sfn, described["mapRunArn"], "FAILED")
        positions = []
        for child in failed:
            child_desc = sfn.describe_execution(executionArn=child["executionArn"])
            positions.append(json.loads(child_desc["input"])["position"])
            assert child_desc["error"] == _ITEM_ERROR, (
                f"a child failed with {child_desc.get('error')!r}, expected {_ITEM_ERROR!r}"
            )
        assert sorted(positions) == every, (
            f"with {tolerate} tolerated the FAILED children are at {sorted(positions)!r}, "
            f"expected {every!r}"
        )
        assert _children(sfn, described["mapRunArn"], "SUCCEEDED") == [], (
            f"with {tolerate} tolerated a child succeeded although every item is broken"
        )

    _drop_machine(sfn, machine_arn, _limit(ctx, 300.0))
    try:
        sfn.describe_state_machine(stateMachineArn=machine_arn)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError("the deleted state machine is still readable")
    code, message = got
    assert code == "StateMachineDoesNotExist", f"a read after the delete answered code {code!r}"
    assert message.startswith("State Machine Does Not Exist: '"), (
        f"a read after the delete answered a message of {len(message)} chars with another opening"
    )
    assert message.endswith(f":stateMachine:{machine_name}'"), (
        f"a read after the delete answered a message of {len(message)} chars not naming the machine"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
