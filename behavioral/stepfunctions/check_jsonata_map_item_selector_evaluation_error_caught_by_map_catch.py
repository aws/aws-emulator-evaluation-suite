"""jsonata-map-item-selector-evaluation-error-caught-by-map-catch."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-map-item-selector-evaluation-error-caught-by-map-catch"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_ERROR = "States.QueryEvaluationError"
_EXPRESSION = "$states.context.Map.Item.Value / 2"
# The Map is the first state, so it is entered at event 2; the cause names it, the field and T2001.
_CAUSE = (
    "An error occurred while executing the state 'Halve' (entered at the event id #2). "
    f"The JSONata expression '{_EXPRESSION}' specified for the field 'ItemSelector/half' threw an "
    'error during evaluation. T2001: The left side of the "/" operator must evaluate to a number'
)
_MACHINE_SHAPE = r"arn:aws[a-z-]*:states:[a-z0-9-]+:\d{12}:stateMachine:[A-Za-z0-9_-]+"


def _time_for(ctx, reserve_s: float, floor_s: float) -> float:
    """Seconds a wait may spend: the runner's time left minus ``reserve_s``, at least ``floor_s``."""
    left = ctx.time_left()
    left = 240.0 if left is None else left
    return max(floor_s, left - reserve_s)


def _cleanup(fn, *absent: str):
    """A teardown calling ``fn``; any error but the resource's not-found codes propagates."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return go


def _stop_running(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _delete_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine and read until it is DELETING or gone, before the role goes."""
    sfn.delete_state_machine(stateMachineArn=arn)
    until = time.monotonic() + min(60.0, _time_for(ctx, 5.0, 10.0))
    while True:
        try:
            # Its executions have all ended, so a DELETING machine no longer uses the role.
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > until:
            raise AssertionError("state machine neither DELETING nor gone after its delete")
        time.sleep(2)


def _run_to_end(ctx, sfn, machine_arn: str, sizes: list) -> tuple:
    """Run one execution over ``sizes`` to a terminal status; return it with the full history."""
    arn = sfn.start_execution(
        stateMachineArn=machine_arn, input=json.dumps({"sizes": sizes})
    )["executionArn"]
    ctx.on_cleanup(_cleanup(lambda a=arn: _stop_running(sfn, a), "ExecutionDoesNotExist"))
    until = time.monotonic() + _time_for(ctx, 30.0, 15.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > until:
            raise AssertionError(f"execution still {desc['status']!r} when its wait ran out")
        time.sleep(1)
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return desc, [e for p in pages for e in p["events"]]


def _entered(events: list) -> list:
    return [e["stateEnteredEventDetails"]["name"] for e in events if e["type"] == "PassStateEntered"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A JSONata ItemSelector that cannot evaluate for one Map item raises States.QueryEvaluationError
    after the earlier items ran; the Map's catcher naming it takes it, not a later States.ALL one.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-isel-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_cleanup(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": "Halve",
        "States": {
            "Halve": {
                "Type": "Map",
                "Items": "{% $states.input.sizes %}",
                "ItemSelector": {"half": "{% " + _EXPRESSION + " %}"},
                # Items run one by one, so the bad item fails only after the good one finished.
                "MaxConcurrency": 1,
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "INLINE"},
                    "StartAt": "Echo",
                    "States": {"Echo": {"Type": "Pass", "End": True}},
                },
                "Catch": [
                    {"ErrorEquals": [_ERROR], "Output": "{% {'fault': $states.errorOutput} %}",
                     "Next": "Caught"},
                    {"ErrorEquals": ["States.ALL"], "Output": "{% {'other': $states.errorOutput} %}",
                     "Next": "Elsewhere"},
                ],
                "Next": "Done",
            },
            "Done": {"Type": "Pass", "End": True},
            "Caught": {"Type": "Pass", "End": True},
            "Elsewhere": {"Type": "Pass", "End": True},
        },
    }
    machine_arn = None
    for attempt in range(8):
        try:
            machine_arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-isel-sm-"), definition=json.dumps(definition),
                roleArn=role_arn, tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # Step Functions cannot assume a just-created role until IAM propagates it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_cleanup(lambda: _delete_machine(ctx, sfn, machine_arn), "StateMachineDoesNotExist"))
    assert re.fullmatch(_MACHINE_SHAPE, machine_arn), (
        f"CreateStateMachine returned an ARN of unexpected shape: {machine_arn!r}"
    )

    # Legal neighbour: numeric items evaluate, and the Map returns each selected item in order.
    ok, ok_events = _run_to_end(ctx, sfn, machine_arn, [4, 10])
    assert ok["status"] == "SUCCEEDED", f"numeric items ended {ok['status']!r}: {ok.get('cause')!r}"
    assert json.loads(ok["output"]) == [{"half": 2}, {"half": 5}], (
        f"the Map over [4, 10] returned {ok.get('output')!r}, expected the halves in order"
    )
    assert _entered(ok_events) == ["Echo", "Echo", "Done"], (
        f"numeric items entered {_entered(ok_events)!r}, expected two iterations then Done"
    )

    bad, bad_events = _run_to_end(ctx, sfn, machine_arn, [4, "ten"])
    assert bad["status"] == "SUCCEEDED", (
        f"a caught {_ERROR} must let the execution succeed; it ended {bad['status']!r} "
        f"with {bad.get('error')!r}"
    )
    assert json.loads(bad["output"]) == {"fault": {"Error": _ERROR, "Cause": _CAUSE}}, (
        f"the catcher naming {_ERROR} must hand on its error output; got {bad.get('output')!r}"
    )
    assert _entered(bad_events) == ["Echo", "Caught"], (
        f"the failing Map entered {_entered(bad_events)!r}: expected the first item's iteration, "
        "then the catcher naming the error and not States.ALL"
    )
    failures = [e["evaluationFailedEventDetails"] for e in bad_events if e["type"] == "EvaluationFailed"]
    assert failures == [{"error": _ERROR, "cause": _CAUSE, "location": "ItemSelector/half",
                         "state": "Halve"}], (
        f"history must record one EvaluationFailed at ItemSelector/half of Halve; got {failures!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
