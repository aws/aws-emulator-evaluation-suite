"""jitterstrategy-in-a-catcher-rejected-at-create-state-machine."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jitterstrategy-in-a-catcher-rejected-at-create-state-machine"
GROUP = "definition-validation"
SERVICES = ["stepfunctions"]

_OWNED = [{"key": "sim2real", "value": CHECK}]
_SIGNAL = "Quote.Stale"


def _flow(jitter_in_catcher: bool) -> str:
    """JitterStrategy FULL on the retrier, or the same field moved into the catcher."""
    retrier = {"ErrorEquals": [_SIGNAL], "IntervalSeconds": 1, "MaxAttempts": 1}
    catcher = {"ErrorEquals": ["States.ALL"], "ResultPath": "$.trap", "Next": "Fallback"}
    (catcher if jitter_in_catcher else retrier)["JitterStrategy"] = "FULL"
    return json.dumps({
        "StartAt": "Quote",
        "States": {
            "Quote": {
                "Type": "Parallel",
                "Branches": [{"StartAt": "Stale", "States": {
                    "Stale": {"Type": "Fail", "Error": _SIGNAL, "Cause": "price expired"},
                }}],
                "Retry": [retrier],
                "Catch": [catcher],
                "Next": "Fallback",
            },
            "Fallback": {"Type": "Pass", "End": True},
        },
    })


def _refused(call):
    """The (code, message) ``call`` is refused with; an accepted call raises instead."""
    try:
        returned = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call returned {returned!r}")


def _not_found_ok(undo, *codes: str):
    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _erase_machine(sfn, arn: str) -> None:
    """Delete, then read until the machine is DELETING or gone, before its role goes."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + 60
    while True:
        try:
            state = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        # An idle machine reads DELETING once the delete is accepted, then disappears later.
        if state == "DELETING":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{arn!r} still '{state}' 60 s after DeleteStateMachine")
        time.sleep(2)


def _end_if_running(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-sfn-catch-jitter-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_not_found_ok(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN not of a role's form (length {len(arn)})"
    )
    return arn


def _create(ctx, sfn, name: str, definition: str, role_arn: str) -> str:
    """CreateStateMachine that registers the delete of whatever it creates.

    A fresh role is refused with AccessDeniedException until it propagates; only that retries.
    """
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(name=name, definition=definition, roleArn=role_arn,
                                           type="STANDARD", tags=_OWNED)["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
            continue
        ctx.on_cleanup(_not_found_ok(lambda a=arn: _erase_machine(sfn, a),
                                     "StateMachineDoesNotExist"))
        return arn
    raise AssertionError("the role never propagated")


def _settled(ctx, sfn, arn: str) -> dict:
    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {cap:.0f} s")
        time.sleep(1)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """JitterStrategy FULL is a retrier field: in a Catcher it fails validation and
    CreateStateMachine with InvalidDefinition, while on the retrier it is accepted and retries.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    role_arn = _role(ctx, iam)

    accepted_name = ctx.unique_name("sim2real-retrier-jitter-")
    accepted = _create(ctx, sfn, accepted_name, _flow(False), role_arn)
    owner = rf"arn:[^:]+:states:{re.escape(ctx.region)}:{ctx.account}"
    assert re.fullmatch(rf"{owner}:stateMachine:{re.escape(accepted_name)}", accepted), (
        f"CreateStateMachine returned an ARN not of a state machine's form (length {len(accepted)})"
    )
    stored = json.loads(sfn.describe_state_machine(stateMachineArn=accepted)["definition"])
    assert stored["States"]["Quote"]["Retry"][0]["JitterStrategy"] == "FULL", (
        f"the retrier's JitterStrategy was not stored as FULL: {stored['States']['Quote']!r}"
    )
    quote_run = ctx.unique_name("quote-")
    execution = sfn.start_execution(stateMachineArn=accepted, name=quote_run,
                                    input="{}")["executionArn"]
    ctx.on_cleanup(lambda a=execution: _end_if_running(sfn, a))
    assert re.fullmatch(
        rf"{owner}:execution:{re.escape(accepted_name)}:{re.escape(quote_run)}", execution), (
        f"StartExecution returned an ARN not of an execution's form (length {len(execution)})"
    )
    final = _settled(ctx, sfn, execution)
    assert final["status"] == "SUCCEEDED", f"the control execution ended {final['status']!r}"
    kinds = [e["type"] for page in sfn.get_paginator("get_execution_history").paginate(
        executionArn=execution) for e in page["events"]]
    first = kinds.index("ParallelStateStarted") if "ParallelStateStarted" in kinds else None
    branch_failed = (kinds.index("FailStateEntered", first + 1)
                     if first is not None and "FailStateEntered" in kinds[first + 1:] else None)
    assert branch_failed is not None and "ParallelStateStarted" in kinds[branch_failed + 1:], (
        "the retrier with JitterStrategy FULL should start Quote again after its branch fails; "
        f"history ran {kinds}"
    )

    location = "/States/Quote/Catch[0]"
    message = "Field 'JitterStrategy' is not supported"
    verdict = sfn.validate_state_machine_definition(definition=_flow(True), type="STANDARD")
    assert (verdict["result"], verdict["diagnostics"]) == ("FAIL", [{
        "severity": "ERROR", "code": "SCHEMA_VALIDATION_FAILED", "message": message,
        "location": location}]), (
        f"a catcher carrying JitterStrategy validated as {verdict['result']!r} "
        f"{verdict['diagnostics']!r}"
    )

    refused_name = ctx.unique_name("sim2real-catcher-jitter-")
    got = _refused(lambda: _create(ctx, sfn, refused_name, _flow(True), role_arn))
    assert got == ("InvalidDefinition", "Invalid State Machine Definition: "
                   f"'SCHEMA_VALIDATION_FAILED: {message} at {location}'"), (
        f"CreateStateMachine with JitterStrategy in the catcher answered {got!r}"
    )
    names = {m["name"] for page in sfn.get_paginator("list_state_machines").paginate()
             for m in page["stateMachines"]}
    assert refused_name not in names, "the refused definition still produced a state machine"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
