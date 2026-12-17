"""jsonata-map-item-selector-evaluation-error-escapes-task-failed-catcher-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-map-item-selector-evaluation-error-escapes-task-failed-catcher-rejected"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_ERROR = "States.QueryEvaluationError"
_SELECT = "$states.context.Map.Item.Value / 2"
# Split is the first state, entered at event 2; the cause names it, the field and JSONata's T2001.
_CAUSE = (
    "An error occurred while executing the state 'Split' (entered at the event id #2). "
    f"The JSONata expression '{_SELECT}' specified for the field 'ItemSelector/share' threw an "
    'error during evaluation. T2001: The left side of the "/" operator must evaluate to a number'
)
_EXECUTION_SHAPE = r"arn:aws[a-z-]*:states:[a-z0-9-]+:\d{12}:execution:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+"


def _allowance(ctx, keep_s: float, at_least_s: float) -> float:
    """How long a wait may run: what the runner leaves minus ``keep_s``, never under ``at_least_s``."""
    remaining = ctx.time_left()
    remaining = 240.0 if remaining is None else remaining
    return max(at_least_s, remaining - keep_s)


def _guarded(undo, *not_found: str):
    """Cleanup for ``undo``: the resource's own not-found codes mean done, anything else raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return call


def _end_if_running(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _retire_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine and read until DELETING or gone, so the role is removed only after."""
    sfn.delete_state_machine(stateMachineArn=arn)
    limit = time.monotonic() + min(60.0, _allowance(ctx, 5.0, 10.0))
    while True:
        try:
            # No execution is still running here, so a DELETING machine no longer uses the role.
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > limit:
            raise AssertionError("state machine neither DELETING nor gone after its delete")
        time.sleep(2)


def _execute(ctx, sfn, machine_arn: str, amounts: list) -> tuple:
    """Start an execution over ``amounts``, poll it to a terminal status, return it and its events."""
    arn = sfn.start_execution(
        stateMachineArn=machine_arn, input=json.dumps({"amounts": amounts})
    )["executionArn"]
    ctx.on_cleanup(_guarded(lambda a=arn: _end_if_running(sfn, a), "ExecutionDoesNotExist"))
    assert re.fullmatch(_EXECUTION_SHAPE, arn), f"StartExecution returned an ARN shaped {arn!r}"
    limit = time.monotonic() + _allowance(ctx, 30.0, 15.0)
    while True:
        state = sfn.describe_execution(executionArn=arn)
        if state["status"] != "RUNNING":
            break
        if time.monotonic() > limit:
            raise AssertionError(f"execution still {state['status']!r} when its wait ran out")
        time.sleep(1)
    history = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return state, [event for page in history for event in page["events"]]


def _pass_entries(events: list) -> list:
    return [e["stateEnteredEventDetails"]["name"] for e in events if e["type"] == "PassStateEntered"]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A Map catcher naming only States.TaskFailed does not take a JSONata ItemSelector failure:
    the execution fails with States.QueryEvaluationError and its catch target never runs.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-isfail-role-")
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(policy),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": "Split",
        "States": {
            "Split": {
                "Type": "Map",
                "Items": "{% $states.input.amounts %}",
                "ItemSelector": {"share": "{% " + _SELECT + " %}"},
                # Serial items: the numeric first item completes before the text one is selected.
                "MaxConcurrency": 1,
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "INLINE"},
                    "StartAt": "Echo",
                    "States": {"Echo": {"Type": "Pass", "End": True}},
                },
                "Catch": [
                    {"ErrorEquals": ["States.TaskFailed"],
                     "Output": "{% {'fault': $states.errorOutput} %}", "Next": "Recovered"},
                ],
                "Next": "Settled",
            },
            "Settled": {"Type": "Pass", "End": True},
            "Recovered": {"Type": "Pass", "End": True},
        },
    }
    machine_arn = None
    for attempt in range(8):
        try:
            machine_arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-isfail-sm-"), definition=json.dumps(definition),
                roleArn=role_arn, tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # Step Functions cannot assume a just-created role until IAM propagates it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_guarded(lambda: _retire_machine(ctx, sfn, machine_arn), "StateMachineDoesNotExist"))

    # Positive control: every amount is numeric, so the same Map completes and Settled runs.
    done, done_events = _execute(ctx, sfn, machine_arn, [6, 8])
    assert done["status"] == "SUCCEEDED", f"numeric amounts ended {done['status']!r}: {done.get('cause')!r}"
    assert json.loads(done["output"]) == [{"share": 3}, {"share": 4}], (
        f"the Map over [6, 8] returned {done.get('output')!r}, expected the halves in order"
    )
    assert _pass_entries(done_events) == ["Echo", "Echo", "Settled"], (
        f"numeric amounts entered {_pass_entries(done_events)!r}, expected two iterations then Settled"
    )

    failed, failed_events = _execute(ctx, sfn, machine_arn, [6, "eight"])
    assert (failed["status"], failed.get("error"), failed.get("cause")) == ("FAILED", _ERROR, _CAUSE), (
        f"a States.TaskFailed catcher must not take an ItemSelector {_ERROR}; the execution ended "
        f"{failed['status']!r} with {failed.get('error')!r}: {failed.get('cause')!r}"
    )
    assert "output" not in failed, f"a failed execution carries no output; got {failed['output']!r}"
    assert _pass_entries(failed_events) == ["Echo"], (
        f"only the first item's iteration may run, and never Recovered; entered {_pass_entries(failed_events)!r}"
    )
    ended = [e["executionFailedEventDetails"] for e in failed_events if e["type"] == "ExecutionFailed"]
    assert ended == [{"error": _ERROR, "cause": _CAUSE}], (
        f"history must end with one ExecutionFailed carrying the evaluation error; got {ended!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
