"""map-catch-naming-states-branch-failed-misses-iteration-error."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "map-catch-naming-states-branch-failed-misses-iteration-error"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_SERVICE_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}

_ITERATION_ERROR = "Invoice.Unpayable"
_ITERATION_CAUSE = "amount must be positive"

_FLOW = {
    "StartAt": "EachInvoice",
    "States": {
        "EachInvoice": {
            "Type": "Map",
            "ItemsPath": "$.invoices",
            "ItemProcessor": {
                "ProcessorConfig": {"Mode": "INLINE"},
                "StartAt": "Gate",
                "States": {
                    "Gate": {
                        "Type": "Choice",
                        "Choices": [{"Variable": "$.amount", "NumericGreaterThan": 0,
                                     "Next": "Accept"}],
                        "Default": "Refuse",
                    },
                    "Accept": {"Type": "Pass", "InputPath": "$.amount", "End": True},
                    "Refuse": {"Type": "Fail", "Error": _ITERATION_ERROR,
                               "Cause": _ITERATION_CAUSE},
                },
            },
            "ResultPath": "$.accepted",
            "Catch": [
                {"ErrorEquals": ["States.BranchFailed"], "ResultPath": "$.branch",
                 "Next": "ByBranchFailed"},
                {"ErrorEquals": [_ITERATION_ERROR], "ResultPath": "$.own",
                 "Next": "ByOwnName"},
            ],
            "End": True,
        },
        "ByBranchFailed": {"Type": "Pass", "Result": "branch-failed", "ResultPath": "$.via",
                           "End": True},
        "ByOwnName": {"Type": "Pass", "Result": "own-name", "ResultPath": "$.via", "End": True},
    },
}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _gone(sfn, arn: str, budget_s: float) -> None:
    """Delete the machine; return once a describe no longer finds it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine not deleted within {budget_s:.0f}s")
        time.sleep(2)


def _execute(sfn, ctx, machine: str, doc: dict) -> tuple[str, dict]:
    arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(doc))["executionArn"]
    deadline = time.monotonic() + max(15.0, min(90.0, _time_left(ctx) - 60.0))
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return arn, desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution over {doc!r} did not finish before its deadline")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Map catcher naming States.BranchFailed does not match a failed iteration: the Map reports
    the iteration's own error and cause, which the catcher naming that error takes; a Map whose
    iterations all succeed reaches neither catcher.
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-mapb-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_SERVICE_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    machine = None
    for attempt in range(10):
        try:
            machine = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-mapb-"), roleArn=role_arn,
                definition=json.dumps(_FLOW), tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # IAM propagation: the fresh role is not yet assumable by the service.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_teardown(lambda: _gone(sfn, machine, 40.0), "StateMachineDoesNotExist"))

    payable = {"invoices": [{"amount": 3}, {"amount": 9}]}
    _, clean = _execute(sfn, ctx, machine, payable)
    assert clean["status"] == "SUCCEEDED", (
        f"all-payable invoices should succeed, got {clean['status']!r} {clean.get('error')!r}"
    )
    assert json.loads(clean["output"]) == {**payable, "accepted": [3, 9]}, (
        f"no catcher should run and $.accepted should hold the amounts, got {clean['output']!r}"
    )

    mixed = {"invoices": [{"amount": 5}, {"amount": -2}]}
    arn, routed = _execute(sfn, ctx, machine, mixed)
    assert routed["status"] == "SUCCEEDED", (
        f"the own-name catcher should recover the execution, got {routed['status']!r} "
        f"error={routed.get('error')!r}"
    )
    got = json.loads(routed["output"])
    assert got == {
        **mixed,
        "own": {"Error": _ITERATION_ERROR, "Cause": _ITERATION_CAUSE},
        "via": "own-name",
    }, f"the iteration's own error should reach the catcher naming it, output was {got!r}"

    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    events = [ev for page in pages for ev in page["events"]]
    entered = [ev["stateEnteredEventDetails"]["name"] for ev in events
               if ev["type"] == "PassStateEntered"]
    assert "ByBranchFailed" not in entered and "ByOwnName" in entered, (
        f"only the own-name catcher should run, entered {entered!r}"
    )
    map_failed = [ev for ev in events if ev["type"] == "MapStateFailed"]
    assert map_failed, "history should record the Map state failing before its catcher ran"

    _gone(sfn, machine, max(30.0, min(240.0, _time_left(ctx) - 60.0)))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
