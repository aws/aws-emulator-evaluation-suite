"""update-map-run-negative-max-concurrency-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-map-run-negative-max-concurrency-rejected"
GROUP = "map_run"
SERVICES = ["stepfunctions"]

_ITEMS = ["north", "south", "east"]
_HOLD_S = 20
# A deleted state machine that ran a Distributed Map stays DELETING for minutes; its role outlives it.
_DELETE_WAIT_S = 420.0
_TAG = [{"key": "sim2real", "value": "update-map-run-negative-max-concurrency-rejected"}]


def _definition() -> str:
    """A Distributed Map that hands each item to a child workflow which holds for a while."""
    return json.dumps({
        "StartAt": "Spread",
        "States": {
            "Spread": {
                "Type": "Map",
                "Label": "Spread",
                "ItemsPath": "$.regions",
                "MaxConcurrency": 1,
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "STANDARD"},
                    "StartAt": "Linger",
                    "States": {"Linger": {"Type": "Wait", "Seconds": _HOLD_S, "End": True}},
                },
                "End": True,
            }
        },
    })


def _budget(ctx, reserve: float) -> float:
    """Seconds a wait may take: what the runner leaves, less ``reserve``, never under a floor."""
    left = ctx.time_left()
    return max(5.0, (300.0 if left is None else left) - reserve)


def _until(read, done, what: str, budget_s: float):
    """Poll ``read()`` until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last={value!r}")
        time.sleep(2)


def _refusal(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; a call that succeeds raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _role(ctx, iam, name: str, flow_arn: str, exec_prefix: str) -> str:
    """An execution role that may start, read and stop the child workflows of its own flow."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, name))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["states:StartExecution", "states:DescribeStateMachine"],
         "Resource": flow_arn},
        {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
         "Resource": [f"{exec_prefix}/*", f"{exec_prefix}:*"]},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="child-workflows", PolicyDocument=json.dumps(grant))
    return arn


def _drop_role(iam, name: str) -> None:
    try:
        iam.delete_role_policy(RoleName=name, PolicyName="child-workflows")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _create_flow(ctx, sfn, name: str, role_arn: str) -> str:
    """Create the state machine, retrying only while the new role has not yet propagated."""
    deadline = time.monotonic() + min(90.0, _budget(ctx, 200.0))
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name, definition=_definition(), roleArn=role_arn, type="STANDARD", tags=_TAG,
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or time.monotonic() > deadline:
                raise
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError("the execution role never became usable by Step Functions")


def _await_role(ctx, sfn, role_arn: str, flow_arn: str) -> None:
    """Wait until Step Functions can act as the new role: three tested calls in a row succeed."""
    probe = json.dumps({
        "Type": "Task", "Resource": "arn:aws:states:::aws-sdk:sfn:describeStateMachine",
        "Parameters": {"StateMachineArn": flow_arn}, "End": True,
    })
    deadline = time.monotonic() + min(120.0, _budget(ctx, 170.0))
    streak, last = 0, None
    for attempt in range(10):
        try:
            last = sfn.test_state(definition=probe, roleArn=role_arn, input="{}")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            last = exc.response["Error"]
        streak = streak + 1 if isinstance(last, dict) and last.get("status") == "SUCCEEDED" else 0
        if streak == 3:
            return
        if time.monotonic() > deadline:
            break
        time.sleep(2 if streak else min(2 ** attempt, 10))
    raise AssertionError(f"Step Functions could not act as the new role; last answer {last!r}")


def _gone(sfn, flow_arn: str) -> bool:
    try:
        sfn.describe_state_machine(stateMachineArn=flow_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return True
        raise
    return False


def _retire_flow(ctx, sfn, flow_arn: str, execution_arn: str) -> None:
    """Stop the execution if one still runs, wait for it and its Map Run to end, then delete."""
    if execution_arn is not None:
        if sfn.describe_execution(executionArn=execution_arn)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=execution_arn, cause="cleanup")
        _until(lambda: sfn.describe_execution(executionArn=execution_arn)["status"],
               lambda s: s != "RUNNING", "execution end", _budget(ctx, 20.0))
        for run in sfn.list_map_runs(executionArn=execution_arn)["mapRuns"]:
            _until(lambda arn=run["mapRunArn"]: sfn.describe_map_run(mapRunArn=arn)["status"],
                   lambda s: s != "RUNNING", "map run end", _budget(ctx, 15.0))
    try:
        sfn.delete_state_machine(stateMachineArn=flow_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    _until(lambda: _gone(sfn, flow_arn), bool, "state machine gone",
           min(_DELETE_WAIT_S, _budget(ctx, 5.0)))


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A running Map Run refuses a maxConcurrency below 0 and keeps its limit, then accepts the
    0 bound and runs every remaining item to success under it."""
    sfn = ctx.client("stepfunctions")
    unchecked = ctx.client("stepfunctions", config=Config(parameter_validation=False))
    iam = ctx.client("iam")

    flow = ctx.unique_name("sim2real-behav-sfn-fan-")
    flow_arn = f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{flow}"
    exec_prefix = f"arn:aws:states:{ctx.region}:{ctx.account}:execution:{flow}"
    role_arn = _role(ctx, iam, ctx.unique_name("sim2real-behav-sfn-fan-role-"), flow_arn, exec_prefix)

    created = _create_flow(ctx, sfn, flow, role_arn)
    assert created == flow_arn, f"state machine ARN {created!r} is not the one its name implies"
    ctx.on_cleanup(lambda: _retire_flow(ctx, sfn, flow_arn, None))
    _await_role(ctx, sfn, role_arn, flow_arn)

    execution_arn = sfn.start_execution(
        stateMachineArn=flow_arn, name="spread", input=json.dumps({"regions": _ITEMS}),
    )["executionArn"]
    ctx.on_cleanup(lambda: _retire_flow(ctx, sfn, flow_arn, execution_arn))

    runs = _until(lambda: sfn.list_map_runs(executionArn=execution_arn)["mapRuns"],
                  bool, "a Map Run for the execution", _budget(ctx, 150.0))
    assert len(runs) == 1, f"expected one Map Run for one Map state, got {len(runs)}"
    assert execution_arn == f"{exec_prefix}:spread", "the execution ARN is not the one its name implies"
    map_run_arn = runs[0]["mapRunArn"]
    shape = rf"arn:aws:states:{re.escape(ctx.region)}:{ctx.account}:mapRun:{re.escape(flow)}/Spread:[A-Za-z0-9-]+"
    assert re.fullmatch(shape, map_run_arn), (
        "the Map Run ARN does not name this Region, account, state machine and Map state label"
    )
    assert runs[0]["executionArn"] == execution_arn, "the listed Map Run belongs to another execution"

    described = sfn.describe_map_run(mapRunArn=map_run_arn)
    assert described["executionArn"] == execution_arn, "the described Map Run belongs to another execution"
    declared = described["maxConcurrency"]
    assert declared == 1, f"the Map Run should carry its declared limit of 1, got {declared!r}"

    got = _refusal(lambda: unchecked.update_map_run(mapRunArn=map_run_arn, maxConcurrency=-1))
    expected = (
        "ValidationException",
        "1 validation error detected: Value '-1' at 'maxConcurrency' failed to satisfy constraint: "
        "Member must have value greater than or equal to 0",
    )
    assert got == expected, f"maxConcurrency -1: expected {expected!r}, got {got!r}"
    kept = sfn.describe_map_run(mapRunArn=map_run_arn)["maxConcurrency"]
    assert kept == 1, f"the refused update changed maxConcurrency from 1 to {kept!r}"

    sfn.update_map_run(mapRunArn=map_run_arn, maxConcurrency=0)
    lifted = _until(lambda: sfn.describe_map_run(mapRunArn=map_run_arn),
                    lambda d: d["maxConcurrency"] == 0, "maxConcurrency 0 on the Map Run",
                    _budget(ctx, 120.0))
    assert lifted["maxConcurrency"] == 0, f"maxConcurrency after the update: {lifted!r}"

    final = _until(lambda: sfn.describe_execution(executionArn=execution_arn)["status"],
                   lambda s: s != "RUNNING", "execution end", _budget(ctx, 40.0))
    assert final == "SUCCEEDED", f"the execution should succeed under the new limit, got {final!r}"
    done = _until(lambda: sfn.describe_map_run(mapRunArn=map_run_arn),
                  lambda d: d["status"] != "RUNNING", "Map Run end", _budget(ctx, 30.0))
    counts = done["itemCounts"]
    assert (done["status"], done["maxConcurrency"]) == ("SUCCEEDED", 0), (
        f"the Map Run should end SUCCEEDED with limit 0, got {done['status']!r} "
        f"maxConcurrency {done['maxConcurrency']!r}"
    )
    assert (counts["succeeded"], counts["failed"], counts["total"]) == (len(_ITEMS), 0, len(_ITEMS)), (
        f"every item should succeed under the lifted limit, got item counts {counts!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
