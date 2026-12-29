"""start-execution-distributed-map-label-arn-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-execution-distributed-map-label-arn-rejected"
GROUP = "executions"
SERVICES = ["stepfunctions"]

_LABEL = "SquareEach"
_SFN_TAGS = [{"key": "sim2real", "value": CHECK}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _delete_machine(sfn, arn: str, budget_s: float) -> None:
    """Delete the machine and wait until it no longer describes, so its role outlives it."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still present {budget_s}s after its delete")
        time.sleep(2)


def _finished(sfn, execution_arn: str, budget_s: float) -> dict:
    """DescribeExecution once the execution has left RUNNING; raises past ``budget_s``."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartExecution refuses a state machine ARN qualified by its Distributed Map label with
    ValidationException and starts nothing; the unqualified ARN then runs under the same name.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_StartExecution.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    left = ctx.time_left()
    left = 300.0 if left is None else left

    role_name = ctx.unique_name("sim2real-sfnlbl-role-")
    machine_name = ctx.unique_name("sim2real-sfnlbl-sm-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    partition = role_arn.split(":")[1]
    machine_arn_expected = (
        f"arn:{partition}:states:{ctx.region}:{ctx.account}:stateMachine:{machine_name}"
    )
    # A Distributed Map starts its children as executions of its own state machine.
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["states:StartExecution"],
             "Resource": [machine_arn_expected]},
            {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
             "Resource": [f"arn:{partition}:states:{ctx.region}:{ctx.account}:execution:"
                          f"{machine_name}/{_LABEL}:*"]},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="map-children",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="map-children"),
        "NoSuchEntity"))

    definition = {
        "StartAt": _LABEL,
        "States": {
            _LABEL: {
                "Type": "Map",
                "Label": _LABEL,
                "ItemsPath": "$.values",
                "MaxConcurrency": 3,
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "EXPRESS"},
                    "StartAt": "Square",
                    "States": {
                        "Square": {"Type": "Pass",
                                   "Parameters": {"n.$": "$", "doubled.$": "States.MathAdd($, $)"},
                                   "End": True},
                    },
                },
                "End": True,
            }
        },
    }
    machine_arn = None
    for attempt in range(10):
        try:
            machine_arn = sfn.create_state_machine(
                name=machine_name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=_SFN_TAGS)["stateMachineArn"]
            break
        except ClientError as exc:
            # A new role is refused until states.amazonaws.com can assume it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda arn=machine_arn: _delete_machine(sfn, arn, 120.0))
    assert machine_arn == machine_arn_expected, (
        f"CreateStateMachine returned {machine_arn!r}, expected the ARN built from its name"
    )

    run_name = ctx.unique_name("run-")
    labeled_arn = f"{machine_arn}/{_LABEL}"
    payload = json.dumps({"values": [2, 3, 5]})
    got = _refusal(lambda: sfn.start_execution(stateMachineArn=labeled_arn, name=run_name,
                                               input=payload))
    assert got == ("ValidationException",
                   "Labeled State Machine ARNs are not supported for this API"), (
        f"StartExecution on the Map-label ARN answered {got!r}"
    )

    execution_arn = (
        f"arn:{partition}:states:{ctx.region}:{ctx.account}:execution:{machine_name}:{run_name}"
    )
    absent = _refusal(lambda: sfn.describe_execution(executionArn=execution_arn))
    assert absent == ("ExecutionDoesNotExist", f"Execution Does Not Exist: '{execution_arn}'"), (
        f"after the refused start, DescribeExecution of its name answered {absent!r}"
    )

    started = sfn.start_execution(stateMachineArn=machine_arn, name=run_name, input=payload)
    assert started["executionArn"] == execution_arn, (
        f"the unqualified start returned {started['executionArn']!r}, expected {execution_arn!r}"
    )

    # The first run can meet the inline policy before it reaches the service; a later run cannot.
    outcome = _finished(sfn, execution_arn, min(180.0, max(30.0, left - 90.0)))
    attempts = 0
    while outcome["status"] != "SUCCEEDED" and attempts < 4:
        attempts += 1
        time.sleep(5 * attempts)  # poll-interval: waits out role policy propagation
        retry = sfn.start_execution(stateMachineArn=machine_arn,
                                    name=f"{run_name}-{attempts}", input=payload)
        outcome = _finished(sfn, retry["executionArn"], 120.0)
    assert outcome["status"] == "SUCCEEDED", (
        f"the unqualified execution ended {outcome['status']!r}: {outcome.get('cause')!r}"
    )
    output = json.loads(outcome["output"])
    assert output == [{"n": 2, "doubled": 4}, {"n": 3, "doubled": 6}, {"n": 5, "doubled": 10}], (
        f"the Distributed Map returned {output!r}"
    )

    map_runs = sfn.list_map_runs(executionArn=outcome["executionArn"])["mapRuns"]
    prefix = f"arn:{partition}:states:{ctx.region}:{ctx.account}:mapRun:{machine_name}/{_LABEL}:"
    assert len(map_runs) == 1 and map_runs[0]["mapRunArn"].startswith(prefix), (
        f"expected one Map Run under the label {_LABEL!r}, got {len(map_runs)} with ARNs of "
        f"form {[m['mapRunArn'].rsplit(':', 1)[0] for m in map_runs]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
