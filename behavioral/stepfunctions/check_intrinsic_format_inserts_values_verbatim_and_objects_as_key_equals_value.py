"""intrinsic-format-inserts-values-verbatim-and-objects-as-key-equals-value."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-format-inserts-values-verbatim-and-objects-as-key-equals-value"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_EXPRESSION = (
    "States.Format('{}|{}|{}|{}|{}', $$.Execution.Name, $.braces, $.quote, $.backslash, $.record)"
)
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    budget = cap_s if left is None else min(cap_s, max(left - 20.0, 5.0))
    return time.monotonic() + budget


def _delete_machine(ctx, sfn, machine_arn: str) -> None:
    """Delete the machine and wait until it is DELETING or gone, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=machine_arn)
    end = _deadline(ctx, 60.0)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=machine_arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        if time.monotonic() > end:
            raise AssertionError(f"state machine is still {status!r} after its delete")
        time.sleep(1)


def _stop_if_running(sfn, execution_arn: str) -> None:
    if sfn.describe_execution(executionArn=execution_arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=execution_arn, error="sim2real.cleanup")


def _create_machine(ctx, sfn, role_arn: str, definition: dict) -> str:
    """A STANDARD machine; retries only while the new role's trust propagates."""
    name = ctx.unique_name("sim2real-fmt-verb-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
            continue
        ctx.on_cleanup(_teardown(lambda a=arn: _delete_machine(ctx, sfn, a),
                                 "StateMachineDoesNotExist"))
        return arn
    raise AssertionError("state machine was never created")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.Format inserts each argument as is: a value holding {}, a quote or a backslash is not
    re-read as template syntax, a context-object path supplies the execution name, and a JSON
    object argument renders in key=value form rather than as JSON text.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-fmt-verb-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Description="sim2real Pass-only state machine role",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    definition = {
        "StartAt": "Render",
        "States": {"Render": {"Type": "Pass", "Parameters": {"line.$": _EXPRESSION},
                              "End": True}},
    }
    machine = _create_machine(ctx, sfn, role_arn, definition)

    token = ctx.unique_name("t-")
    run_name = ctx.unique_name("run-")
    payload = {"braces": "{}", "quote": "it's", "backslash": "a\\b", "record": {"k": [1, token]}}
    execution_arn = sfn.start_execution(
        stateMachineArn=machine, name=run_name, input=json.dumps(payload))["executionArn"]
    ctx.on_cleanup(_teardown(lambda e=execution_arn: _stop_if_running(sfn, e),
                             "ExecutionDoesNotExist"))
    end = _deadline(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > end:
            raise AssertionError("the execution is still RUNNING")
        time.sleep(1)

    assert desc["status"] == "SUCCEEDED", (
        f"{_EXPRESSION} ended {desc['status']!r}: error={desc.get('error')!r} "
        f"cause={desc.get('cause')!r}"
    )
    expected = f'{run_name}|{{}}|it\'s|a\\b|{{k=[1,"{token}"]}}'
    output = json.loads(desc["output"])
    assert output == {"line": expected}, f"rendered {output!r}, expected {{'line': {expected!r}}}"

    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    exits = [json.loads(e["stateExitedEventDetails"]["output"])
             for page in pages for e in page["events"] if e["type"] == "PassStateExited"]
    assert exits == [output], (
        f"the Pass state's exit output in history was {exits!r}, expected the execution output"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
