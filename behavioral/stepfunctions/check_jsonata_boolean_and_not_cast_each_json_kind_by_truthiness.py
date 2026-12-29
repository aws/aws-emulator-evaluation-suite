"""jsonata-boolean-and-not-cast-each-json-kind-by-truthiness."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-boolean-and-not-cast-each-json-kind-by-truthiness"
GROUP = "jsonata_functions"
SERVICES = ["stepfunctions"]

_STATE = "Cast"

# One value per truthiness rule: strings by emptiness, numbers by zero, arrays by any member,
# objects by emptiness, plus null and both booleans.
_VALUES = {
    "empty_text": "",
    "text_false": "false",
    "one_space": " ",
    "zero": 0,
    "negative_fraction": -0.5,
    "nothing": None,
    "flag_on": True,
    "flag_off": False,
    "empty_list": [],
    "all_falsy_list": [0, "", False, None],
    "one_truthy_member": [0, "", 7],
    "nested_empties": [[], [[]]],
    "lone_one": [1],
    "empty_map": {},
    "map_of_zero": {"a": 0},
}

_ASSUMABLE_BY_STATES = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _casts_true(value) -> bool:
    """JSONata's cast to Boolean, written out from the language's truthiness table."""
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value != ""
    if isinstance(value, list):
        return any(_casts_true(member) for member in value)
    return bool(value)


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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """JSONata $boolean casts every JSON kind by its truthiness rule (empty or zero is false, an
    array by any member) and $not is its exact inverse, a function casting to false.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-sfn-truth-")[:64]
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUMABLE_BY_STATES,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role: iam.delete_role(RoleName=n), "NoSuchEntity"))
    _arn_shape(role_arn, rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", "role")

    cast = {k: f"{{% $boolean($states.input.v.{k}) %}}" for k in _VALUES}
    negated = {k: f"{{% $not($states.input.v.{k}) %}}" for k in _VALUES}
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": _STATE,
        "States": {
            _STATE: {
                "Type": "Pass",
                "Output": {
                    "cast": cast,
                    "negated": negated,
                    "function_cast": "{% $boolean($uppercase) %}",
                    "function_negated": "{% $not($uppercase) %}",
                },
                "End": True,
            },
        },
    }
    machine_name = ctx.unique_name("sim2real-sfn-truth-")[:80]
    machine = _new_machine(sfn, machine_name, role_arn, definition)
    ctx.on_cleanup(_teardown(lambda a=machine: _remove_machine(ctx, sfn, a),
                             "StateMachineDoesNotExist"))
    _arn_shape(
        machine,
        rf"arn:aws[a-z-]*:states:{re.escape(ctx.region)}:{ctx.account}:stateMachine:"
        rf"{re.escape(machine_name)}",
        "state machine",
    )

    desc, events = _run_to_end(ctx, sfn, machine, {"v": _VALUES})
    assert desc["status"] == "SUCCEEDED", (
        f"the cast execution ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])

    expected = {k: _casts_true(v) for k, v in _VALUES.items()}
    assert out["cast"] == expected, f"$boolean gave {out['cast']!r}, expected {expected!r}"
    kinds = {k: type(v).__name__ for k, v in out["cast"].items()}
    assert set(kinds.values()) == {"bool"}, f"$boolean must return JSON booleans, got {kinds!r}"
    inverse = {k: not v for k, v in expected.items()}
    assert out["negated"] == inverse, f"$not gave {out['negated']!r}, expected {inverse!r}"
    kinds = {k: type(v).__name__ for k, v in out["negated"].items()}
    assert set(kinds.values()) == {"bool"}, f"$not must return JSON booleans, got {kinds!r}"
    pair = (out["function_cast"], out["function_negated"])
    assert [type(v) for v in pair] == [bool, bool], (
        f"a function cast and negated must give JSON booleans, got {pair!r}"
    )
    assert pair == (False, True), (
        f"a function cast to {out['function_cast']!r} and negated to {out['function_negated']!r},"
        " expected False and True"
    )

    exited = [e["stateExitedEventDetails"] for e in events if e["type"] == "PassStateExited"]
    assert [d["name"] for d in exited] == [_STATE], f"Pass state exits recorded: {exited!r}"
    assert json.loads(exited[0]["output"]) == out, (
        f"the state's exit output {exited[0]['output']!r} differs from the execution output"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
