"""jsonata-each-applies-its-function-to-every-key-value-pair-of-an-object."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-each-applies-its-function-to-every-key-value-pair-of-an-object"
GROUP = "jsonata_functions"
SERVICES = ["stepfunctions"]

_STATE = "Visit"

# Four keys of different value kinds, one of them non-ASCII.
_RECORD = {"alpha": 1, "beta": "two", "gamma": [3, 4], "名前": {"x": None}}
_LONE = {"only": "x"}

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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """JSONata $each calls its function once per key of an object with the value, key and object,
    one result for a one-key object collapses to that value, and an empty object yields nothing.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-sfn-each-")[:64]
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUMABLE_BY_STATES,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role: iam.delete_role(RoleName=n), "NoSuchEntity"))
    _arn_shape(role_arn, rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", "role")

    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": _STATE,
        "States": {
            _STATE: {
                "Type": "Pass",
                "Output": {
                    "pairs": "{% $each($states.input.record, function($v, $k) "
                             "{ {'key': $k, 'value': $v} }) %}",
                    "kinds": "{% $each($states.input.record, function($v) { $type($v) }) %}",
                    "whole": "{% $each($states.input.record, function($v, $k, $o) "
                             "{ $count($keys($o)) }) %}",
                    "count": "{% $count($each($states.input.record, function($v) { $v })) %}",
                    "lone": "{% $each($states.input.lone, function($v, $k) { $k & ':' & $v }) %}",
                    "none": "{% $count($each($states.input.none, function($v) { $v })) %}",
                },
                "End": True,
            },
        },
    }
    machine_name = ctx.unique_name("sim2real-sfn-each-")[:80]
    machine = _new_machine(sfn, machine_name, role_arn, definition)
    ctx.on_cleanup(_teardown(lambda a=machine: _remove_machine(ctx, sfn, a),
                             "StateMachineDoesNotExist"))
    _arn_shape(
        machine,
        rf"arn:aws[a-z-]*:states:{re.escape(ctx.region)}:{ctx.account}:stateMachine:"
        rf"{re.escape(machine_name)}",
        "state machine",
    )

    desc, events = _run_to_end(ctx, sfn, machine, {"record": _RECORD, "lone": _LONE, "none": {}})
    assert desc["status"] == "SUCCEEDED", (
        f"the $each execution ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])

    # Key order is not part of the claim: compare the visited pairs as a set.
    pairs = out["pairs"]
    assert isinstance(pairs, list) and len(pairs) == len(_RECORD), (
        f"$each over {len(_RECORD)} keys returned {pairs!r}"
    )
    seen = {p["key"]: p["value"] for p in pairs}
    assert seen == _RECORD, f"$each visited {seen!r}, expected every pair of {_RECORD!r}"
    want_kinds = sorted(["number", "string", "array", "object"])
    assert sorted(out["kinds"]) == want_kinds, (
        f"a one-parameter function saw values of kinds {out['kinds']!r}, expected {want_kinds!r}"
    )
    assert out["whole"] == [len(_RECORD)] * len(_RECORD), (
        f"the third parameter must be the whole object each time, got counts {out['whole']!r}"
    )
    assert out["count"] == len(_RECORD), f"$count($each(...)) was {out['count']!r}"
    assert out["lone"] == "only:x", (
        f"$each over one key must collapse to its single result 'only:x', got {out['lone']!r}"
    )
    assert out["none"] == 0, f"$each over an empty object must yield nothing, got {out['none']!r}"

    exited = [e["stateExitedEventDetails"] for e in events if e["type"] == "PassStateExited"]
    assert [d["name"] for d in exited] == [_STATE], f"Pass state exits recorded: {exited!r}"
    assert json.loads(exited[0]["output"]) == out, (
        f"the state's exit output {exited[0]['output']!r} differs from the execution output"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
