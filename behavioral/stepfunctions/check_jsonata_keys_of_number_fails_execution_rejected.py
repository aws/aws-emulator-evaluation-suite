"""jsonata-keys-of-number-fails-execution-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-keys-of-number-fails-execution-rejected"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_ENDED = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}
_EVAL_ERROR = "States.QueryEvaluationError"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found):
    """Wrap a delete for cleanup; anything but the named not-found codes propagates."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_machine_and_wait(sfn, arn, budget_s=45.0):
    """Delete the state machine, then poll until it is gone so its role outlives it."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return
        raise
    stop = time.monotonic() + budget_s
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"state machine still {status!r} {budget_s:.0f} s after its delete")
        time.sleep(2)


def _machine_with_role(ctx, sfn, definition):
    """A STANDARD machine and its permissionless execution role, both deleted at cleanup."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-sfnkeys-role-")
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(policy),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))

    for n in range(1, 11):
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-sfnkeys-"), definition=json.dumps(definition),
                roleArn=role_arn, type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # CreateStateMachine refuses a role IAM has not finished propagating.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or n == 10:
                raise
            time.sleep(min(n * 2, 10))
    ctx.on_cleanup(lambda a=arn: _delete_machine_and_wait(sfn, a))
    return arn


def _start_and_wait(ctx, sfn, machine_arn, doc):
    """Return (executionArn, DescribeExecution) once the execution has ended."""
    arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("try-"), input=json.dumps(doc),
    )["executionArn"]
    give_up = time.monotonic() + max(20.0, _time_left(ctx) - 30.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] in _ENDED:
            return arn, desc
        if time.monotonic() > give_up:
            raise AssertionError(f"execution stayed {desc['status']!r} past the deadline")
        time.sleep(1)


def _entered(sfn, execution_arn):
    """Names of every state the execution entered, read from its full history."""
    names = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn):
        for event in page["events"]:
            details = event.get("stateEnteredEventDetails")
            if details:
                names.append(details["name"])
    return names


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """$keys over a number has no result, so the JSONata state fails the execution with
    States.QueryEvaluationError and the next state never runs; an object input lists its keys.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _machine_with_role(ctx, sfn, {
        "QueryLanguage": "JSONata",
        "StartAt": "ListKeys",
        "States": {
            "ListKeys": {
                "Type": "Pass",
                "Output": {"names": "{% $keys($states.input.subject) %}"},
                "Next": "Record",
            },
            "Record": {
                "Type": "Pass",
                "Output": {"count": "{% $count($states.input.names) %}",
                           "names": "{% $states.input.names %}"},
                "End": True,
            },
        },
    })

    subject = {"zone": "north", "bay": 7, "open": True}
    _, good = _start_and_wait(ctx, sfn, machine, {"subject": subject})
    assert good["status"] == "SUCCEEDED", (
        f"object input ended {good['status']!r}: "
        f"error={good.get('error')!r} cause={good.get('cause')!r}"
    )
    good_out = json.loads(good["output"])
    assert sorted(good_out.get("names") or []) == sorted(subject), (
        f"$keys of an object gave {good_out.get('names')!r}, expected the keys {sorted(subject)!r}"
    )
    assert good_out.get("count") == len(subject), f"next state saw {good_out!r}"

    bad_arn, bad = _start_and_wait(ctx, sfn, machine, {"subject": 1234})
    assert bad["status"] == "FAILED", (
        f"$keys of a number must fail the execution, it ended {bad['status']!r} "
        f"with output {bad.get('output')!r}"
    )
    got = (bad.get("error"), bad.get("cause"))
    want = (
        _EVAL_ERROR,
        "An error occurred while executing the state 'ListKeys' (entered at the event id #2). "
        "The JSONata expression '$keys($states.input.subject)' specified for the field "
        "'Output/names' returned nothing (undefined).",
    )
    assert got == want, f"failure was {got!r}, expected {want!r}"
    assert "output" not in bad, f"a failed execution reported output {bad.get('output')!r}"
    entered = _entered(sfn, bad_arn)
    assert entered == ["ListKeys"], (
        f"only ListKeys may be entered before the failure, history shows {entered!r}"
    )
    # Deletion is asynchronous; wait here, where the budget allows it, until the machine is gone.
    _delete_machine_and_wait(sfn, machine, max(30.0, _time_left(ctx) - 60.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
