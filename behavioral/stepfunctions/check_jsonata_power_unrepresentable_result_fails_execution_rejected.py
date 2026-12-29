"""jsonata-power-unrepresentable-result-fails-execution-rejected."""
from __future__ import annotations

import json
import math
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-power-unrepresentable-result-fails-execution-rejected"
GROUP = "jsonata_functions"
SERVICES = ["stepfunctions"]

_STATE = "Raise"
_EXPR = "$power($states.input.base, $states.input.exp)"
_QUERY_ERROR = "States.QueryEvaluationError"

_ASSUMABLE_BY_STATES = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _teardown(undo, *not_found: str):
    """Cleanup that runs ``undo``; any code other than the resource's not-found ones raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return call


def _arn_shape(arn: str, pattern: str, what: str) -> None:
    """Fail unless ``arn`` has the documented form of ``what`` (reported by shape, not value)."""
    assert isinstance(arn, str) and re.fullmatch(pattern, arn), (
        f"the {what} ARN does not have its documented form (length {len(str(arn))})"
    )


def _within(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 30.0))


def _remove_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine and read it until it is DELETING or gone, before its role goes.

    Every execution has already ended, so a DELETING machine no longer assumes the role.
    """
    sfn.delete_state_machine(stateMachineArn=arn)
    stop = time.monotonic() + _within(ctx, 45.0)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        if time.monotonic() > stop:
            raise AssertionError(f"the deleted state machine still reads {status!r}")
        time.sleep(2)


def _new_machine(sfn, name: str, role_arn: str, definition: dict) -> str:
    """CreateStateMachine, backing off while the new role cannot yet be assumed."""
    pause = 1.0
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name, roleArn=role_arn, definition=json.dumps(definition), type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            # A freshly created role's trust policy takes a moment to reach Step Functions.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("CreateStateMachine never accepted the role")


def _run_to_end(ctx, sfn, machine_arn: str, payload) -> tuple[dict, list]:
    """Start one execution, poll until it leaves RUNNING, and return it with its history."""
    run_arn = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps(payload))[
        "executionArn"
    ]
    machine_name = machine_arn.rsplit(":", 1)[-1]
    _arn_shape(
        run_arn,
        rf"arn:aws[a-z-]*:states:{re.escape(ctx.region)}:{ctx.account}:execution:"
        rf"{re.escape(machine_name)}:[0-9a-f]{{8}}(-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}",
        "execution",
    )
    stop = time.monotonic() + _within(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=run_arn)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > stop:
            raise AssertionError(f"execution still {desc['status']!r} at its deadline")
        time.sleep(1)
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=run_arn)
    return desc, [event for page in pages for event in page["events"]]


def _cause(base: str, exponent: str) -> str:
    return (
        f"An error occurred while executing the state '{_STATE}' (entered at the event id #2). "
        f"The JSONata expression '{_EXPR}' specified for the field 'Output' threw an error "
        "during evaluation. D3061: The power function has resulted in a value that cannot be "
        f"represented as a JSON number: base={base}, exponent={exponent}"
    )


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """JSONata $power whose result is not a JSON number (a negative base to a fractional power, an
    overflow) fails the execution with States.QueryEvaluationError D3061; finite powers succeed.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-sfn-pow-")[:64]
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUMABLE_BY_STATES,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role: iam.delete_role(RoleName=n), "NoSuchEntity"))
    _arn_shape(role_arn, rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", "role")

    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": _STATE,
        "States": {_STATE: {"Type": "Pass", "Output": f"{{% {_EXPR} %}}", "End": True}},
    }
    machine_name = ctx.unique_name("sim2real-sfn-pow-")[:80]
    machine = _new_machine(sfn, machine_name, role_arn, definition)
    ctx.on_cleanup(_teardown(lambda a=machine: _remove_machine(ctx, sfn, a),
                             "StateMachineDoesNotExist"))
    _arn_shape(
        machine,
        rf"arn:aws[a-z-]*:states:{re.escape(ctx.region)}:{ctx.account}:stateMachine:"
        rf"{re.escape(machine_name)}",
        "state machine",
    )

    # The legal neighbours: a fractional power of a positive base, an integer power of a
    # negative one, and a large power that stays finite.
    for base, exp, want in ((4, 0.5, 2), (-8, 3, -512), (10, 300, 1e300)):
        good, history = _run_to_end(ctx, sfn, machine, {"base": base, "exp": exp})
        assert good["status"] == "SUCCEEDED", (
            f"$power({base}, {exp}) ended {good['status']!r}: {good.get('cause')!r}"
        )
        got = json.loads(good["output"])
        assert type(got) in (int, float) and math.isclose(got, want, rel_tol=1e-9), (
            f"$power({base}, {exp}) gave {got!r}, expected {want!r}"
        )
        exits = [e["stateExitedEventDetails"] for e in history if e["type"] == "PassStateExited"]
        assert [d["name"] for d in exits] == [_STATE], (
            f"$power({base}, {exp}) recorded Pass state exits {[d['name'] for d in exits]!r}"
        )
        assert json.loads(exits[0]["output"]) == got, (
            f"$power({base}, {exp}): the state exit output differs from the execution output"
        )

    for base, exp, shown in ((-8, 0.5, ("-8", "0.5")), (10, 400, ("10", "400"))):
        bad, events = _run_to_end(ctx, sfn, machine, {"base": base, "exp": exp})
        got = (bad["status"], bad.get("error"), bad.get("cause"))
        assert got == ("FAILED", _QUERY_ERROR, _cause(*shown)), f"$power({base}, {exp}) gave {got!r}"
        assert "output" not in bad, f"the failed execution carried output {bad.get('output')!r}"
        kinds = [e["type"] for e in events]
        assert "PassStateExited" not in kinds, f"the failing state still exited: {kinds!r}"
        assert kinds[-1] == "ExecutionFailed", f"history ends with {kinds[-1]!r}: {kinds!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
