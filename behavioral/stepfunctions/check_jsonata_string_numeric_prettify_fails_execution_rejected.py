"""jsonata-string-numeric-prettify-fails-execution-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-string-numeric-prettify-fails-execution-rejected"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_STATE = "Serialize"
_EXPR = "$string($states.input.record, $states.input.indent)"
_RECORD = {"order": "B-204", "lines": [{"sku": "k1", "n": 2}, {"sku": "k2", "n": 5}]}
_EVAL_ERROR = "States.QueryEvaluationError"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _bounded(ctx, cap_s: float) -> float:
    """A wait no longer than ``cap_s`` and inside what the runner has left."""
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 25.0))


def _unless_absent(undo, *absent_codes: str):
    """Cleanup calling ``undo``; only the listed not-found codes mean it is already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return call


def _role(ctx) -> str:
    """A permissionless role Step Functions can assume for a machine of Pass states."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-strfmt-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_unless_absent(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _remove_machine(ctx, sfn, arn: str, cap_s: float = 45.0) -> None:
    """Delete the machine, then read until it is gone so the role is removed after it."""
    _unless_absent(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                   "StateMachineDoesNotExist")()
    deadline = time.monotonic() + _bounded(ctx, cap_s)
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still readable {cap_s:.0f} s after its delete")
        time.sleep(2)


def _machine(ctx, sfn, role_arn: str, definition: dict) -> str:
    """CreateStateMachine, backing off only while the fresh role cannot yet be assumed."""
    name = ctx.unique_name("sim2real-sfn-strfmt-sm-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
            continue
        ctx.on_cleanup(lambda a=arn: _remove_machine(ctx, sfn, a))
        return arn
    raise AssertionError("CreateStateMachine never succeeded")


def _finish(ctx, sfn, machine_arn: str, payload: dict) -> dict:
    """Start one execution and return DescribeExecution once it is no longer RUNNING."""
    exec_arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("fmt-"), input=json.dumps(payload),
    )["executionArn"]
    deadline = time.monotonic() + _bounded(ctx, 90.0)
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} at its deadline")
        time.sleep(1)


def _events(sfn, exec_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn)
    return [event for page in pages for event in page["events"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """JSONata $string takes a boolean prettify flag (true indents by two spaces, false is compact);
    the number 1 in that slot fails the execution with States.QueryEvaluationError and T0410.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _role(ctx)
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": _STATE,
        "States": {
            _STATE: {"Type": "Pass", "Output": {"text": "{% " + _EXPR + " %}"}, "End": True},
        },
    }
    machine = _machine(ctx, sfn, role_arn, definition)

    pretty = _finish(ctx, sfn, machine, {"record": _RECORD, "indent": True})
    assert pretty["status"] == "SUCCEEDED", (
        f"indent=true must evaluate, got {pretty['status']!r} cause={pretty.get('cause')!r}"
    )
    text = json.loads(pretty["output"])["text"]
    assert text == json.dumps(_RECORD, indent=2), f"indent=true rendered {text!r}"

    compact = _finish(ctx, sfn, machine, {"record": _RECORD, "indent": False})
    assert compact["status"] == "SUCCEEDED", (
        f"indent=false must evaluate, got {compact['status']!r} cause={compact.get('cause')!r}"
    )
    text = json.loads(compact["output"])["text"]
    assert text == json.dumps(_RECORD, separators=(",", ":")), f"indent=false rendered {text!r}"

    bad = _finish(ctx, sfn, machine, {"record": _RECORD, "indent": 1})
    assert bad["status"] == "FAILED", (
        f"a numeric prettify flag must fail the execution, got {bad['status']!r} "
        f"output={bad.get('output')!r}"
    )
    cause = (
        f"An error occurred while executing the state '{_STATE}' (entered at the event id #2). "
        f"The JSONata expression '{_EXPR}' specified for the field 'Output/text' threw an error "
        "during evaluation. T0410: Argument 2 of function \"string\" does not match function "
        "signature"
    )
    assert (bad.get("error"), bad.get("cause")) == (_EVAL_ERROR, cause), (
        f"execution failed with error={bad.get('error')!r} cause={bad.get('cause')!r}"
    )
    assert bad.get("output") is None, f"the failed execution carried output {bad['output']!r}"

    events = _events(sfn, bad["executionArn"])
    kinds = [e["type"] for e in events]
    failed = [e["executionFailedEventDetails"] for e in events if e["type"] == "ExecutionFailed"]
    assert [(d.get("error"), d.get("cause")) for d in failed] == [(_EVAL_ERROR, cause)], (
        f"history must record one ExecutionFailed with the same error and cause: {failed!r}"
    )
    assert "PassStateExited" not in kinds, f"the failing state must not exit: {kinds!r}"


    # A STANDARD machine can stay DELETING for minutes; its role is removed only once it is gone.
    _remove_machine(ctx, sfn, machine, 240.0)

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
