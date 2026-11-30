"""intrinsic-array-contains-empty-zero-single-and-unicode-edges."""
from __future__ import annotations

import json
import time
import unicodedata

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-array-contains-empty-zero-single-and-unicode-edges"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}

_PROBES = {
    "emptyHasZero": "States.ArrayContains($.nothing, $.zero)",
    "builtEmptyHasZero": "States.ArrayContains(States.Array(), $.zero)",
    "zerosHaveZero": "States.ArrayContains($.zeros, $.zero)",
    "zerosHaveFalse": "States.ArrayContains($.zeros, false)",
    "loneHasItself": "States.ArrayContains($.lone, $.word)",
    "loneHasOther": "States.ArrayContains($.lone, 'quartz')",
    "composedFound": "States.ArrayContains($.glyphs, $.composed)",
    "decomposedFound": "States.ArrayContains($.glyphs, $.decomposed)",
    "snowmanFound": "States.ArrayContains($.glyphs, $.snowman)",
}

_MEMBERSHIP = {
    "StartAt": "Probe",
    "States": {
        "Probe": {
            "Type": "Pass",
            "Parameters": {f"{key}.$": expr for key, expr in _PROBES.items()},
            "End": True,
        }
    },
}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _absent(sfn, arn: str) -> bool:
    try:
        sfn.describe_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return True
        raise
    return False


def _delete_and_await(sfn, arn: str, budget_s: float) -> None:
    """Delete the state machine and poll describe until it no longer finds it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + budget_s
    while not _absent(sfn, arn):
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still described {budget_s:.0f} s after its delete")
        time.sleep(2)


def _delete_role_after(iam, sfn, role_name: str, machines: list) -> None:
    """Delete the role only once every state machine created with it is gone."""
    deadline = time.monotonic() + 40
    for arn in machines:
        while not _absent(sfn, arn):
            if time.monotonic() > deadline:
                raise AssertionError("a state machine was still deleting, so its role was kept")
            time.sleep(2)
    iam.delete_role(RoleName=role_name)


def _create_machine(ctx, sfn, role_arn: str) -> str:
    """Create the membership machine, retrying only while the fresh role is not assumable."""
    name = ctx.unique_name("sim2real-member-")
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name,
                definition=json.dumps(_MEMBERSHIP),
                roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _terminal(ctx, sfn, execution_arn: str) -> dict:
    """Describe the execution until it leaves RUNNING."""
    deadline = time.monotonic() + max(15.0, min(120.0, _time_left(ctx) - 60))
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at its deadline: {desc['status']!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.ArrayContains is false on an empty array, matches 0 but not false in [0], decides a
    one-element array both ways, and matches non-ASCII text only in the same normalization form.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role_name = ctx.unique_name("sim2real-member-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    machines: list = []
    ctx.on_cleanup(
        _teardown(lambda: _delete_role_after(iam, sfn, role_name, machines), "NoSuchEntity")
    )

    machine_arn = _create_machine(ctx, sfn, role_arn)
    ctx.on_cleanup(
        _teardown(
            lambda: sfn.delete_state_machine(stateMachineArn=machine_arn),
            "StateMachineDoesNotExist",
        )
    )
    machines.append(machine_arn)

    composed = unicodedata.normalize("NFC", "Zoë café")
    decomposed = unicodedata.normalize("NFD", composed)
    assert composed != decomposed, "the two normalization forms must differ for this probe"
    payload = {
        "nothing": [],
        "zero": 0,
        "zeros": [0],
        "lone": ["basalt"],
        "word": "basalt",
        "glyphs": [composed, "☃", "東京"],
        "composed": composed,
        "decomposed": decomposed,
        "snowman": "☃",
    }
    execution_arn = sfn.start_execution(
        stateMachineArn=machine_arn, input=json.dumps(payload, ensure_ascii=False)
    )["executionArn"]
    desc = _terminal(ctx, sfn, execution_arn)
    assert desc["status"] == "SUCCEEDED", (
        f"membership execution ended {desc['status']!r}: error={desc.get('error')!r} "
        f"cause={desc.get('cause')!r}"
    )
    got = json.loads(desc["output"])
    expected = {
        "emptyHasZero": False,
        "builtEmptyHasZero": False,
        "zerosHaveZero": True,
        "zerosHaveFalse": False,
        "loneHasItself": True,
        "loneHasOther": False,
        "composedFound": True,
        "decomposedFound": False,
        "snowmanFound": True,
    }
    wrong = {k: got.get(k) for k in expected if got.get(k) is not expected[k]}
    assert not wrong, f"ArrayContains answers that differ from {expected!r}: {wrong!r}"
    assert set(got) == set(expected), f"output keys {sorted(got)!r}, expected {sorted(expected)!r}"

    echoed = json.loads(sfn.describe_execution(executionArn=execution_arn)["input"])
    assert echoed["glyphs"] == payload["glyphs"], (
        f"stored input changed the non-ASCII strings: {echoed['glyphs']!r}"
    )

    _delete_and_await(sfn, machine_arn, max(30.0, _time_left(ctx) - 60))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
