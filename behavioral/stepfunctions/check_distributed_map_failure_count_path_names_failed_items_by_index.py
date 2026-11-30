"""distributed-map-failure-count-path-names-failed-items-by-index."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "distributed-map-failure-count-path-names-failed-items-by-index"
GROUP = "distributed_map"
SERVICES = ["stepfunctions"]

_ITEMS = [{"sku": f"part-{n}", "broken": n in (1, 3)} for n in range(5)]
_BROKEN_INDEXES = [1, 3]
_TOLERATE = len(_BROKEN_INDEXES)
_ITEM_ERROR = "Item.Refused"
_TERMINAL = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")


def _definition() -> dict:
    return {
        "StartAt": "Spread",
        "States": {
            "Spread": {
                "Type": "Map",
                "ItemsPath": "$.items",
                "MaxConcurrency": 5,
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
    role = ctx.unique_name("sim2real-behav-mapcnt-")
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


def _launch(ctx, sfn, machine_arn: str) -> tuple[dict, str]:
    """Run to a terminal state; a run that started no child is the role still propagating."""
    pause = 2.0
    for _ in range(6):
        arn = sfn.start_execution(
            stateMachineArn=machine_arn, name=ctx.unique_name("sim2real-run-"),
            input=json.dumps({"items": _ITEMS, "tolerate": _TOLERATE}),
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Distributed Map whose ToleratedFailureCountPath resolves to 2 succeeds with 2 of 5 items
    failing; DescribeMapRun reports that count and those totals, and the FAILED children are
    exactly the items at index 1 and 3, each carrying the item's own error.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/state-map-distributed.html
    """
    sfn = ctx.client("stepfunctions")
    machine_name = ctx.unique_name("sim2real-behav-mapcnt-")
    role_arn = _make_role(ctx, machine_name)
    machine_arn = _make_machine(ctx, sfn, machine_name, role_arn)

    desc, execution_arn = _launch(ctx, sfn, machine_arn)
    assert desc["status"] == "SUCCEEDED", (
        f"with {_TOLERATE} failures tolerated and {_TOLERATE} items failing the run ended "
        f"{desc['status']!r} ({desc.get('error')!r})"
    )

    map_run_arn = _map_run(sfn, execution_arn)
    described = sfn.describe_map_run(mapRunArn=map_run_arn)
    assert described["status"] == "SUCCEEDED", f"map run status {described['status']!r}"
    assert described["toleratedFailureCount"] == _TOLERATE, (
        f"toleratedFailureCount {described['toleratedFailureCount']!r}, expected the "
        f"{_TOLERATE} the path resolved to"
    )
    assert described["toleratedFailurePercentage"] == 0, (
        f"toleratedFailurePercentage {described['toleratedFailurePercentage']!r}, expected 0"
    )
    items = described["itemCounts"]
    want = (len(_ITEMS), len(_ITEMS) - _TOLERATE, _TOLERATE, 0, 0)
    got = (items["total"], items["succeeded"], items["failed"], items["running"],
           items["pending"])
    assert got == want, f"itemCounts (total, succeeded, failed, running, pending) {got!r}"
    runs = described["executionCounts"]
    got_runs = (runs["total"], runs["succeeded"], runs["failed"])
    assert got_runs == want[:3], f"executionCounts (total, succeeded, failed) {got_runs!r}"

    failed = _children(sfn, map_run_arn, "FAILED")
    positions = []
    for child in failed:
        child_desc = sfn.describe_execution(executionArn=child["executionArn"])
        payload = json.loads(child_desc["input"])
        positions.append(payload["position"])
        assert payload["entry"] == _ITEMS[payload["position"]], (
            f"child at index {payload['position']!r} carried entry {payload['entry']!r}"
        )
        assert child_desc["error"] == _ITEM_ERROR, (
            f"child at index {payload['position']!r} failed with {child_desc.get('error')!r}"
        )
    assert sorted(positions) == _BROKEN_INDEXES, (
        f"FAILED children are at indexes {sorted(positions)!r}, expected {_BROKEN_INDEXES!r}"
    )

    passed = _children(sfn, map_run_arn, "SUCCEEDED")
    kept = sorted(json.loads(sfn.describe_execution(executionArn=c["executionArn"])["input"])
                  ["position"] for c in passed)
    healthy = [n for n in range(len(_ITEMS)) if n not in _BROKEN_INDEXES]
    assert kept == healthy, f"SUCCEEDED children are at indexes {kept!r}, expected {healthy!r}"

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
