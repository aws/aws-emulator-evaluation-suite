"""jsonata-each-given-a-string-fails-execution-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'jsonata-each-given-a-string-fails-execution-rejected'
GROUP = 'jsonata'
SERVICES = ['stepfunctions']
_PREFIX = "sim2real-sfn-jeachs-"

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _tolerate(undo, *absent_codes):
    """A cleanup running ``undo``: the resource's own not-found codes mean done, others raise."""

    def cleanup() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return cleanup


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 30.0))


def _retire_machine(sfn, arn: str) -> None:
    """Delete the state machine and read it until it no longer exists, so its role goes after it."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    stop = time.monotonic() + 240.0
    nap = 1.0
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"state machine still {status!r} 240 s after DeleteStateMachine")
        time.sleep(nap)
        nap = min(nap * 2, 15.0)


def _jsonata_machine(ctx, sfn, start: str, states: dict) -> str:
    """A STANDARD JSONata machine under a role of its own; Pass and Choice states need no grant."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name(_PREFIX)
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_tolerate(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    definition = json.dumps({"QueryLanguage": "JSONata", "StartAt": start, "States": states})
    name = ctx.unique_name(_PREFIX)
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # Until IAM propagates the new role, Step Functions cannot assume it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(1.5 * 2 ** attempt, 12.0))
    ctx.on_cleanup(lambda a=arn: _retire_machine(sfn, a))
    return arn


def _execute(ctx, sfn, machine: str, payload: dict) -> dict:
    """Start one execution on ``payload`` and return DescribeExecution once it is no longer RUNNING."""
    execution = sfn.start_execution(
        stateMachineArn=machine, input=json.dumps(payload),
    )["executionArn"]
    limit = _cap(ctx, 120.0)
    stop = time.monotonic() + limit
    while True:
        seen = sfn.describe_execution(executionArn=execution)
        if seen["status"] != "RUNNING":
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"execution on {payload!r} still RUNNING after {limit:.0f} s")
        time.sleep(1.0)


def _events(sfn, execution: str) -> list:
    """Every history event of ``execution``, following nextToken to the end."""
    events, token = [], None
    while True:
        page = sfn.get_execution_history(
            executionArn=execution, **({"nextToken": token} if token else {}),
        )
        events.extend(page["events"])
        token = page.get("nextToken")
        if not token:
            return events


_EXPR = "$each($states.input.subject, function($v, $k) { $k })"


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """$each given a string where its object argument belongs fails the execution with
    States.QueryEvaluationError, while the same machine given an object returns its keys.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _jsonata_machine(ctx, sfn, "Keys", {
        "Keys": {"Type": "Pass", "Output": {"keys": "{% " + _EXPR + " %}"}, "End": True},
    })

    control = _execute(ctx, sfn, machine, {"subject": {"north": 1, "south": 2}})
    assert control["status"] == "SUCCEEDED", (
        f"$each over an object must evaluate; status={control['status']!r} "
        f"cause={control.get('cause')!r}"
    )
    keys = json.loads(control["output"]).get("keys")
    assert isinstance(keys, list) and sorted(keys) == ["north", "south"], (
        f"$each over an object returned {control.get('output')!r}"
    )

    refused = _execute(ctx, sfn, machine, {"subject": "north"})
    assert refused["status"] == "FAILED", (
        f"$each over a string must fail the execution, it ended {refused['status']!r} "
        f"with output {refused.get('output')!r}"
    )
    assert "output" not in refused, f"the failed execution carried output {refused['output']!r}"
    history = _events(sfn, refused["executionArn"])
    entered = [e for e in history if e["type"] == "PassStateEntered"]
    assert len(entered) == 1, f"the Pass state was entered {len(entered)} times"
    expected = (
        "States.QueryEvaluationError",
        f"An error occurred while executing the state 'Keys' (entered at the event id "
        f"#{entered[0]['id']}). The JSONata expression '{_EXPR}' specified for the field "
        "'Output/keys' threw an error during evaluation. T0410: Argument 1 of function "
        '"each" does not match function signature',
    )
    observed = (refused.get("error"), refused.get("cause"))
    assert observed == expected, f"the failure was {observed!r}, expected {expected!r}"
    kinds = [e["type"] for e in history]
    assert "PassStateExited" not in kinds, f"the failing Pass state still exited: {kinds!r}"
    failures = [
        (e["executionFailedEventDetails"].get("error"), e["executionFailedEventDetails"].get("cause"))
        for e in history if e["type"] == "ExecutionFailed"
    ]
    assert failures == [expected], f"ExecutionFailed details were {failures!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
