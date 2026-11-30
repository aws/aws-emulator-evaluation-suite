"""jsonata-exists-with-a-second-argument-fails-the-execution-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-exists-with-a-second-argument-fails-the-execution-rejected"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_TRUST_STATES = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_PROBE = "Probe"
_GOOD = "$exists($states.input.marker)"
_BAD = "$exists($states.input.marker, 2)"


def _cleanup_raising(undo, *gone_codes):
    """Wrap a teardown so a failure raises unless it is the resource's own not-found code."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _seconds(ctx, upper_s: float, lower_s: float = 15.0) -> float:
    """How long a wait may run: the runner's remaining time less a margin, within bounds."""
    left = ctx.time_left()
    if left is None:
        return upper_s
    return max(lower_s, min(upper_s, left - 20.0))


def _retire(ctx, sfn, arn: str) -> None:
    """Delete a machine and poll until it is gone or DELETING, so the role is removed after it."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return
        raise
    deadline = time.monotonic() + _seconds(ctx, 50.0, 10.0)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        # Its executions are terminal, so a machine marked DELETING no longer uses its role.
        if status == "DELETING":
            return
        if time.monotonic() > deadline:
            raise AssertionError("state machine still describable after delete")
        time.sleep(2)


def _role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-sfn-exists-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST_STATES),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_cleanup_raising(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _pass_machine(ctx, sfn, role_arn: str, output: dict) -> str:
    """A STANDARD JSONata machine whose one Pass state emits ``output``."""
    definition = json.dumps({
        "QueryLanguage": "JSONata",
        "StartAt": _PROBE,
        "States": {_PROBE: {"Type": "Pass", "Output": output, "End": True}},
    })
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-sfn-exists-"), definition=definition,
                roleArn=role_arn, type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            # Step Functions refuses a role it cannot assume yet; IAM propagation lifts that.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
            continue
        ctx.on_cleanup(lambda a=arn: _retire(ctx, sfn, a))
        return arn
    raise AssertionError("create_state_machine kept refusing the new role")


def _run_once(ctx, sfn, machine_arn: str, payload: dict) -> tuple[dict, list]:
    """Start an execution and poll it to a terminal status; return it and its history."""
    exec_arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("exists-"), input=json.dumps(payload),
    )["executionArn"]
    deadline = time.monotonic() + _seconds(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > deadline:
            raise AssertionError("a one-Pass-state execution never left RUNNING")
        time.sleep(1)
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn)
    return desc, [event for page in pages for event in page["events"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """$exists accepts a value of any JSON type, but called with a second argument its signature
    check fails the state with States.QueryEvaluationError and the execution produces no output.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _role(ctx, ctx.client("iam"))
    payload = {"marker": ctx.unique_name("marker-")}

    control = _pass_machine(ctx, sfn, role_arn, {
        "found": "{% " + _GOOD + " %}",
        "missing": "{% $exists($states.input.absent) %}",
        "byType": "{% [$exists(null), $exists(false), $exists(0), $exists(''), $exists([]), "
                  "$exists({}), $exists($sum)] %}",
    })
    broken = _pass_machine(ctx, sfn, role_arn, {"found": "{% " + _BAD + " %}"})

    ok, ok_events = _run_once(ctx, sfn, control, payload)
    assert ok["status"] == "SUCCEEDED", (
        f"the one-argument control ended {ok['status']!r}: cause={ok.get('cause')!r}"
    )
    assert json.loads(ok["output"]) == {"found": True, "missing": False, "byType": [True] * 7}, (
        f"one-argument $exists results were {ok['output']!r}"
    )
    assert [e["type"] for e in ok_events if e["type"] == "PassStateExited"] == ["PassStateExited"], (
        "the control's history does not show its Pass state exiting"
    )

    bad, bad_events = _run_once(ctx, sfn, broken, payload)
    expected_cause = (
        f"An error occurred while executing the state '{_PROBE}' (entered at the event id #2). "
        f"The JSONata expression '{_BAD}' specified for the field 'Output/found' threw an error "
        f'during evaluation. T0410: Argument 2 of function "exists" does not match function '
        f"signature"
    )
    assert bad["status"] == "FAILED", f"the two-argument call ended {bad['status']!r}, expected FAILED"
    assert (bad.get("error"), bad.get("cause")) == ("States.QueryEvaluationError", expected_cause), (
        f"execution failed with error={bad.get('error')!r} cause={bad.get('cause')!r}"
    )
    assert "output" not in bad, f"a failed execution still reported output {bad['output']!r}"

    kinds = [e["type"] for e in bad_events]
    assert kinds == ["ExecutionStarted", "PassStateEntered", "EvaluationFailed", "ExecutionFailed"], (
        f"history of the failing execution was {kinds!r}"
    )
    evaluation = bad_events[2]["evaluationFailedEventDetails"]
    assert (evaluation["error"], evaluation["cause"], evaluation["state"]) == (
        "States.QueryEvaluationError", expected_cause, _PROBE,
    ), f"EvaluationFailed details were {evaluation!r}"
    failed = bad_events[3]["executionFailedEventDetails"]
    assert (failed["error"], failed["cause"]) == ("States.QueryEvaluationError", expected_cause), (
        f"ExecutionFailed details were {failed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
