"""jsonata-exists-reads-index-filter-and-variable-paths."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-exists-reads-index-filter-and-variable-paths"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_DELETE_WAIT_S = 900.0

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})

_INPUT = {
    "rows": [{"sku": "r-1", "qty": 1}, {"sku": "r-2", "qty": 0}, {"sku": "r-3"}],
    "empty": [],
    "label": "crate",
}

# Each probe's expected answer: whether the expression selects any value at all.
_PROBES = {
    "firstIndex": ("$states.input.rows[0]", True),
    "lastIndex": ("$states.input.rows[-1]", True),
    "pastEnd": ("$states.input.rows[3]", False),
    "beforeStart": ("$states.input.rows[-4]", False),
    "emptyIndex": ("$states.input.empty[0]", False),
    "mappedSome": ("$states.input.rows.qty", True),
    "filterHit": ("$states.input.rows[sku='r-2']", True),
    "filterMiss": ("$states.input.rows[sku='r-9']", False),
    "fieldOfHitWithout": ("$states.input.rows[sku='r-3'].qty", False),
    "intoString": ("$states.input.label.size", False),
    "assigned": ("$picked", True),
    "assignedNull": ("$blank", True),
}

_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "Pick",
    "States": {
        "Pick": {
            "Type": "Pass",
            "Assign": {"picked": "{% $states.input.rows[1] %}", "blank": None},
            "Next": "Probe",
        },
        "Probe": {
            "Type": "Pass",
            "Output": {key: f"{{% $exists({expr}) %}}" for key, (expr, _) in _PROBES.items()},
            "End": True,
        },
    },
}


def _wait_s(ctx, cap_s: float = 120.0) -> float:
    """How long one wait may run: at most ``cap_s``, and inside what the runner leaves."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 30.0))


def _undo(fn, *gone: str):
    """A cleanup that runs ``fn``; it returns quietly only on the resource's own not-found codes."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_it


def _drop_machine(ctx, sfn, arn: str, cap_s: float = 45.0) -> None:
    """Delete the machine and read it until it is not found, so its role is removed after it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + _wait_s(ctx, cap_s)
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the state machine still describes after its delete")
        time.sleep(2)


def _drop_role(sfn, iam, role: str, machines: list) -> None:
    """Delete the role only once none of ``machines`` still describes; otherwise raise, keeping it."""
    for arn in machines:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                continue
            raise
        raise AssertionError("a state machine using the role still describes, so the role is kept")
    iam.delete_role(RoleName=role)


def _make_machine(sfn, name: str, role_arn: str) -> str:
    """Create the machine; IAM can refuse a role this new until it has propagated."""
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name, definition=json.dumps(_DEFINITION), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _finish(ctx, sfn, machine_arn: str, name: str, payload: dict) -> dict:
    """Start one execution on ``payload`` and describe it until it is no longer RUNNING."""
    started = sfn.start_execution(
        stateMachineArn=machine_arn, input=json.dumps(payload))["executionArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:states:[a-z0-9-]+:\d{{12}}:execution:{re.escape(name)}:[0-9a-f-]{{36}}",
        started,
    ), f"StartExecution returned an execution ARN of unexpected form: {started!r}"
    deadline = time.monotonic() + _wait_s(ctx)
    while True:
        desc = sfn.describe_execution(executionArn=started)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"the execution was still RUNNING after {_wait_s(ctx)}s")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """$exists is true for an in-range or negative array index, a matching filter, a mapped field
    and an assigned variable (null included), and false past either end, on a miss or into a string.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/workflow-variables.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-sfn-exists-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    machines: list = []
    ctx.on_cleanup(_undo(lambda: _drop_role(sfn, iam, role, machines), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-sfn-exists-")
    machine = _make_machine(sfn, name, role_arn)
    machines.append(machine)
    ctx.on_cleanup(_undo(lambda: _drop_machine(ctx, sfn, machine), "StateMachineDoesNotExist"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:states:[a-z0-9-]+:\d{{12}}:stateMachine:{re.escape(name)}", machine
    ), f"CreateStateMachine returned an ARN of unexpected form: {machine!r}"

    desc = _finish(ctx, sfn, machine, name, _INPUT)
    assert desc["status"] == "SUCCEEDED", (
        f"the execution ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])
    want = {key: expected for key, (_, expected) in _PROBES.items()}
    wrong = {k: (_PROBES[k][0], out.get(k), v) for k, v in want.items() if out.get(k) is not v}
    assert not wrong, f"$exists answers that differ, (path, got, want): {wrong!r}"
    assert set(out) == set(want), f"output keys {sorted(out)!r}, expected {sorted(want)!r}"

    # A STANDARD machine can stay DELETING for minutes; the role must outlive it.
    _drop_machine(ctx, sfn, machine, _DELETE_WAIT_S)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
