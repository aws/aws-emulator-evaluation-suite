"""jsonata-retrier-maxattempts-expression-rejected-literal-zero-runs-once."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-retrier-maxattempts-expression-rejected-literal-zero-runs-once"
GROUP = "definition-validation"
SERVICES = ["stepfunctions"]

_SIM2REAL = [{"key": "sim2real", "value": CHECK}]
_ERR = "Stock.Missing"
_AT = "/States/Reserve/Retry[0]/MaxAttempts"


def _jsonata_machine(max_attempts) -> str:
    return json.dumps({
        "QueryLanguage": "JSONata",
        "StartAt": "Reserve",
        "States": {"Reserve": {
            "Type": "Parallel",
            "Branches": [{"StartAt": "Short", "States": {
                "Short": {"Type": "Fail", "Error": _ERR, "Cause": "no stock"},
            }}],
            "Retry": [{"ErrorEquals": [_ERR], "IntervalSeconds": 1, "MaxAttempts": max_attempts}],
            "End": True,
        }},
    })


def _code_and_message(call):
    """What ``call`` is refused with; it raises when the call is accepted."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call should have been refused but returned {reply!r}")


def _skip_absent(undo, *absent: str):
    def do() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return do


def _retire_machine(sfn, arn: str) -> None:
    """Delete, then read until it is DELETING or gone; its role is deleted after."""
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


def _stop_live(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _make_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-sfn-maxatt-expr-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_skip_absent(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole's ARN does not have a role's form (length {len(arn)})"
    )
    return arn


def _new_machine(ctx, sfn, name: str, definition: str, role_arn: str) -> str:
    """Creates and registers the delete; retries only a not-yet-propagated role's refusal."""
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(name=name, definition=definition, roleArn=role_arn,
                                           type="STANDARD", tags=_SIM2REAL)["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
            continue
        ctx.on_cleanup(_skip_absent(lambda a=arn: _retire_machine(sfn, a),
                                    "StateMachineDoesNotExist"))
        return arn
    raise AssertionError("the role was not assumable in time")


def _done(ctx, sfn, arn: str) -> dict:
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
    """Under QueryLanguage JSONata a retrier's MaxAttempts takes no {% %} expression: it fails
    validation and CreateStateMachine with InvalidDefinition, while a literal 0 never retries.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    role_arn = _make_role(ctx, iam)

    literal_name = ctx.unique_name("sim2real-maxatt-literal-")
    literal = _new_machine(ctx, sfn, literal_name, _jsonata_machine(0), role_arn)
    scope = rf"arn:[^:]+:states:{re.escape(ctx.region)}:{ctx.account}"
    assert re.fullmatch(rf"{scope}:stateMachine:{re.escape(literal_name)}", literal), (
        f"CreateStateMachine's ARN does not have a state machine's form (length {len(literal)})"
    )
    reserve_run = ctx.unique_name("reserve-")
    execution = sfn.start_execution(stateMachineArn=literal, name=reserve_run,
                                    input="{}")["executionArn"]
    ctx.on_cleanup(lambda a=execution: _stop_live(sfn, a))
    assert re.fullmatch(
        rf"{scope}:execution:{re.escape(literal_name)}:{re.escape(reserve_run)}", execution), (
        f"StartExecution's ARN does not have an execution's form (length {len(execution)})"
    )
    final = _done(ctx, sfn, execution)
    assert (final["status"], final.get("error")) == ("FAILED", _ERR), (
        f"MaxAttempts 0 should fail the execution with {_ERR!r}; got "
        f"{final['status']!r} {final.get('error')!r}"
    )
    events = [e for page in sfn.get_paginator("get_execution_history").paginate(
        executionArn=execution) for e in page["events"]]
    first = next(i for i, e in enumerate(events) if e["type"] == "ParallelStateStarted")
    rerun = [e["id"] for e in events[first + 1:] if e["type"] == "ParallelStateStarted"]
    assert not rerun, f"MaxAttempts 0 must never retry; Reserve started again at events {rerun}"

    expression = "{% 0 %}"
    verdict = sfn.validate_state_machine_definition(definition=_jsonata_machine(expression),
                                                    type="STANDARD")
    assert (verdict["result"], verdict["diagnostics"]) == ("FAIL", [{
        "severity": "ERROR", "code": "SCHEMA_VALIDATION_FAILED",
        "message": "Expected value of type Integer", "location": _AT}]), (
        f"MaxAttempts {expression!r} validated as {verdict['result']!r} {verdict['diagnostics']!r}"
    )
    refused_name = ctx.unique_name("sim2real-maxatt-expr-")
    got = _code_and_message(lambda: _new_machine(ctx, sfn, refused_name,
                                                 _jsonata_machine(expression), role_arn))
    assert got == ("InvalidDefinition", "Invalid State Machine Definition: "
                   f"'SCHEMA_VALIDATION_FAILED: Expected value of type Integer at {_AT}'"), (
        f"CreateStateMachine with MaxAttempts {expression!r} answered {got!r}"
    )
    names = {m["name"] for page in sfn.get_paginator("list_state_machines").paginate()
             for m in page["stateMachines"]}
    assert refused_name not in names, "the refused definition still produced a state machine"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
