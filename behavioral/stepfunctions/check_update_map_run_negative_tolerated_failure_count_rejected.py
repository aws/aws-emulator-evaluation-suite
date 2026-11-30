"""update-map-run-negative-tolerated-failure-count-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-map-run-negative-tolerated-failure-count-rejected"
GROUP = "map-run-limits"
SERVICES = ["stepfunctions"]

# Teardown waits for the execution to finish its children, then for the deletion to complete.
_TEARDOWN_BUDGET_S = 360.0

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}

# Both children run at once and hold on a Wait, so the Map Run stays in progress while it is
# updated and then succeeds on its own.
_DEFINITION = {
    "StartAt": "FanOut",
    "States": {
        "FanOut": {
            "Type": "Map",
            "ItemsPath": "$.items",
            "MaxConcurrency": 2,
            "ItemProcessor": {
                "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "STANDARD"},
                "StartAt": "Hold",
                "States": {"Hold": {"Type": "Wait", "Seconds": 45, "End": True}},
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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _poll(read, done, what: str, budget_s: float):
    """Re-read until ``done(value)`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 2.0)


def _settle(sfn, execution_arn: str, budget_s: float) -> None:
    """Wait until the execution and each Map Run under it are terminal."""
    _poll(
        lambda: sfn.describe_execution(executionArn=execution_arn)["status"],
        lambda status: status != "RUNNING",
        "execution terminal",
        budget_s,
    )
    for run in sfn.list_map_runs(executionArn=execution_arn)["mapRuns"]:
        _poll(
            lambda arn=run["mapRunArn"]: sfn.describe_map_run(mapRunArn=arn)["status"],
            lambda status: status != "RUNNING",
            "map run terminal",
            budget_s,
        )


def _delete_machine(sfn, arn: str, budget_s: float) -> None:
    sfn.delete_state_machine(stateMachineArn=arn)

    def gone() -> bool:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return True
            raise
        return False

    _poll(gone, bool, "state machine deleted", budget_s)


def _delete_role(iam, role: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName="distributed-map")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An in-progress Map Run takes toleratedFailureCount 0, its documented minimum, and refuses -1
    with a validation error that leaves the stored count at 0.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/state-map-distributed.html
    """
    # The SDK checks the model's minimum before sending; the service's own answer is the claim.
    sfn = ctx.client("stepfunctions", config=Config(parameter_validation=False))
    iam = ctx.client("iam")
    machine = ctx.unique_name("sim2real-behav-sfn-maprun-")
    role = ctx.unique_name("sim2real-behav-sfn-maprole-")
    machine_arn = f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{machine}"

    iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="distributed-map",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "states:StartExecution", "Resource": machine_arn},
                    {
                        "Effect": "Allow",
                        "Action": ["states:DescribeExecution", "states:StopExecution"],
                        "Resource": (
                            f"arn:aws:states:{ctx.region}:{ctx.account}:execution:{machine}*"
                        ),
                    },
                ],
            }
        ),
    )
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]
    # fixed-wait: IAM exposes no read that says a new role and its policy are usable by the
    # service yet; the bounded fresh-start loop below covers a propagation this wait misses.
    time.sleep(10)

    created = sfn.create_state_machine(
        name=machine,
        definition=json.dumps(_DEFINITION),
        roleArn=role_arn,
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    assert created["stateMachineArn"] == machine_arn, (
        f"state machine ARN {created['stateMachineArn']!r} differs from {machine_arn!r}"
    )
    ctx.on_cleanup(
        _teardown(
            lambda: _delete_machine(sfn, machine_arn, min(_TEARDOWN_BUDGET_S, ctx.time_left())),
            "StateMachineDoesNotExist",
        )
    )

    map_run_arn = None
    found = None
    for attempt in range(3):
        execution_arn = sfn.start_execution(
            stateMachineArn=machine_arn,
            name=f"run-{attempt}",
            input=json.dumps({"items": [1, 2]}),
        )["executionArn"]
        ctx.on_cleanup(
            lambda arn=execution_arn: _settle(sfn, arn, min(_TEARDOWN_BUDGET_S, ctx.time_left()))
        )

        def running_map_run(arn=execution_arn):
            status = sfn.describe_execution(executionArn=arn)["status"]
            runs = sfn.list_map_runs(executionArn=arn)["mapRuns"]
            if runs and sfn.describe_map_run(mapRunArn=runs[0]["mapRunArn"])["status"] == "RUNNING":
                return runs[0]["mapRunArn"]
            return None if status == "RUNNING" else f"execution {status}"

        found = _poll(running_map_run, bool, "a running map run", min(40.0, ctx.time_left()))
        if found.startswith("arn:"):
            map_run_arn = found
            break
    assert map_run_arn, f"no execution kept a Map Run running; the last ended with {found!r}"

    sfn.update_map_run(mapRunArn=map_run_arn, toleratedFailureCount=2)
    raised = sfn.describe_map_run(mapRunArn=map_run_arn)["toleratedFailureCount"]
    assert raised == 2, f"toleratedFailureCount after setting 2 reads {raised!r}"

    sfn.update_map_run(mapRunArn=map_run_arn, toleratedFailureCount=0)
    floor = sfn.describe_map_run(mapRunArn=map_run_arn)["toleratedFailureCount"]
    assert floor == 0, f"toleratedFailureCount after setting the minimum 0 reads {floor!r}"

    got = _refusal(lambda: sfn.update_map_run(mapRunArn=map_run_arn, toleratedFailureCount=-1))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value '-1' at 'toleratedFailureCount' failed to satisfy "
        "constraint: Member must have value greater than or equal to 0",
    ), f"toleratedFailureCount -1 answered {got!r}"

    after = sfn.describe_map_run(mapRunArn=map_run_arn)["toleratedFailureCount"]
    assert after == 0, f"the refused update changed toleratedFailureCount to {after!r}"

    # The Map Run that took the updates still finishes its items.
    _settle(sfn, execution_arn, min(180.0, ctx.time_left()))
    final = sfn.describe_map_run(mapRunArn=map_run_arn)
    assert (final["status"], final["executionCounts"]["succeeded"]) == ("SUCCEEDED", 2), (
        f"map run ended {final['status']!r} with counts {final['executionCounts']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
