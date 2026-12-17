"""jsonata-range-boolean-step-fails-execution-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-range-boolean-step-fails-execution-rejected"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

# A deleted STANDARD machine can stay DELETING for minutes before it is gone.
_GONE_WAIT_S = 360.0

_TRUST_STATES = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

_STATE = "Count"
_FIELD = "evens"
_EXPRESSION = "$range(0, 6, $states.input.step)"
_MACHINE = {
    "QueryLanguage": "JSONata",
    "StartAt": _STATE,
    "States": {
        _STATE: {"Type": "Pass", "Output": {_FIELD: "{% " + _EXPRESSION + " %}"}, "End": True},
    },
}


def _ignore_missing(undo, *missing_codes):
    """Wrap ``undo`` so only the listed not-found codes pass silently; any other error raises."""

    def wrapped() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing_codes:
                raise

    return wrapped


def _delete_machine_and_wait(sfn, machine_arn: str) -> None:
    """Delete the state machine, then read it until it is gone so its role is removed after it."""
    try:
        sfn.delete_state_machine(stateMachineArn=machine_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + _GONE_WAIT_S
    pause = 1.0
    while True:
        try:
            state = sfn.describe_state_machine(stateMachineArn=machine_arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still {state!r} {_GONE_WAIT_S} s after DeleteStateMachine")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _make_machine(ctx, sfn) -> str:
    """A STANDARD machine on a role of its own with no permissions, which a Pass state needs."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-sfn-rstep-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_TRUST_STATES,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-sfn-rstep-")
    for attempt in range(8):
        try:
            machine_arn = sfn.create_state_machine(
                name=name, definition=json.dumps(_MACHINE), roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A new role becomes assumable by the service only after IAM propagates it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(lambda a=machine_arn: _delete_machine_and_wait(sfn, a))
    assert re.fullmatch(
        rf"arn:[^:]+:states:{re.escape(ctx.region)}:{ctx.account}:stateMachine:{re.escape(name)}",
        machine_arn,
    ), f"CreateStateMachine returned an ARN of unexpected shape: {machine_arn!r}"
    return machine_arn


def _run_to_end(sfn, machine_arn: str, payload: dict) -> dict:
    """Start one execution and read DescribeExecution until it leaves RUNNING."""
    exec_arn = sfn.start_execution(
        stateMachineArn=machine_arn, input=json.dumps(payload),
    )["executionArn"]
    assert exec_arn.split(":")[5] == "execution", f"StartExecution returned {exec_arn!r}"
    deadline = time.monotonic() + 90.0
    while True:
        described = sfn.describe_execution(executionArn=exec_arn)
        if described["status"] != "RUNNING":
            return described
        if time.monotonic() > deadline:
            raise AssertionError(f"execution with input {payload!r} still RUNNING after 90 s")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """$range given a boolean as its delta argument fails the execution with
    States.QueryEvaluationError and no output; the same machine given a numeric delta counts up.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    machine_arn = _make_machine(ctx, sfn)

    control = _run_to_end(sfn, machine_arn, {"step": 2})
    assert control["status"] == "SUCCEEDED", (
        f"a numeric delta must evaluate; status={control['status']!r} "
        f"error={control.get('error')!r} cause={control.get('cause')!r}"
    )
    assert json.loads(control["output"]) == {_FIELD: [0, 2, 4, 6]}, (
        f"$range(0, 6, 2) produced {control.get('output')!r}, expected [0, 2, 4, 6]"
    )

    refused = _run_to_end(sfn, machine_arn, {"step": True})
    assert refused["status"] == "FAILED", (
        f"a boolean delta must fail the execution; status={refused['status']!r} "
        f"output={refused.get('output')!r}"
    )
    observed = (refused.get("error"), refused.get("cause"))
    expected = (
        "States.QueryEvaluationError",
        f"An error occurred while executing the state '{_STATE}' (entered at the event id #2). "
        f"The JSONata expression '{_EXPRESSION}' specified for the field 'Output/{_FIELD}' threw "
        'an error during evaluation. T0410: Argument 3 of function "range" does not match '
        "function signature",
    )
    assert observed == expected, f"the boolean delta failed with {observed!r}, expected {expected!r}"
    assert "output" not in refused, f"the failed execution carried output {refused['output']!r}"

    history = sfn.get_execution_history(
        executionArn=refused["executionArn"], maxResults=50,
    )["events"]
    kinds = [event["type"] for event in history]
    assert "PassStateEntered" in kinds, f"the Pass state was never entered: {kinds!r}"
    assert "PassStateExited" not in kinds, f"the failing Pass state still exited: {kinds!r}"
    failures = [e["executionFailedEventDetails"] for e in history if e["type"] == "ExecutionFailed"]
    assert [(f.get("error"), f.get("cause")) for f in failures] == [expected], (
        f"the history's ExecutionFailed details were {failures!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
