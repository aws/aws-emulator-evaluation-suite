"""jsonata-number-casts-strings-booleans-and-numbers."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-number-casts-strings-booleans-and-numbers"
GROUP = "jsonata-functions"
SERVICES = ["stepfunctions"]

_CAST = "Cast"
_PRINCIPAL_DOC = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_WORKFLOW = {
    "QueryLanguage": "JSONata",
    "StartAt": _CAST,
    "States": {
        _CAST: {
            "Type": "Pass",
            "Output": {
                "integer": "{% $number($states.input.intText) %}",
                "exponent": "{% $number($states.input.expText) %}",
                "fraction": "{% $number($states.input.fracText) %}",
                "already": "{% $number($states.input.count) %}",
                "yes": "{% $number($states.input.flagOn) %}",
                "no": "{% $number($states.input.flagOff) %}",
                "summed": "{% $number($states.input.intText) + $number($states.input.fracText) %}",
                "kind": "{% $type($number($states.input.intText)) %}",
            },
            "End": True,
        }
    },
}
_STOPPED = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _undo(fn, absent: str):
    """A teardown for ``fn``; the ``absent`` code is the only failure taken as already gone."""

    def _apply() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == absent:
                return
            raise

    return _apply


def _delete_machine(sfn, arn: str, ctx) -> None:
    """Delete the idle machine; finished when it is not found or reports DELETING."""
    # The execution list can trail DescribeExecution, so wait for it to show none running.
    settle = time.monotonic() + 20
    while True:
        active = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        if not active:
            break
        if time.monotonic() > settle:
            raise AssertionError(f"{len(active)} execution(s) still listed RUNNING at teardown")
        time.sleep(2)
    sfn.delete_state_machine(stateMachineArn=arn)
    end = time.monotonic() + max(10.0, min(30.0, _time_left(ctx) - 10))
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        # The role is not assumed by a DELETING machine whose executions have all ended.
        if status == "DELETING":
            return
        if time.monotonic() > end:
            raise AssertionError(f"machine still {status!r} after DeleteStateMachine")
        time.sleep(2)


def _machine(sfn, name: str, role_arn: str) -> str:
    """Create the workflow, waiting out IAM propagation of its brand-new role."""
    backoff = 2.0
    for n in range(10):
        try:
            made = sfn.create_state_machine(
                name=name,
                definition=json.dumps(_WORKFLOW),
                roleArn=role_arn,
                type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )
            return made["stateMachineArn"]
        except ClientError as exc:
            if n == 9 or exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
        time.sleep(backoff)
        backoff = min(backoff * 1.5, 10.0)
    raise AssertionError("the role was never accepted")


def _await(ctx, sfn, machine: str, given: dict) -> dict:
    """StartExecution on ``given`` and poll it until a terminal status."""
    arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(given))["executionArn"]
    bound = time.monotonic() + max(15.0, _time_left(ctx) - 30)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] in _STOPPED:
            return desc
        if time.monotonic() > bound:
            raise AssertionError(f"execution not finished, status {desc['status']!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """JSONata $number parses integer, exponent and fractional strings to numbers, returns a
    number unchanged and maps true to 1 and false to 0, each result typed as a number.
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-number-")

    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_PRINCIPAL_DOC),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    machine = _machine(sfn, ctx.unique_name("sim2real-number-"), role_arn)
    ctx.on_cleanup(lambda m=machine: _delete_machine(sfn, m, ctx))

    given = {
        "intText": "907",
        "expText": "-3.5e2",
        "fracText": "0.25",
        "count": 64,
        "flagOn": True,
        "flagOff": False,
    }
    desc = _await(ctx, sfn, machine, given)
    assert desc["status"] == "SUCCEEDED", (
        f"$number ended {desc['status']!r}, error={desc.get('error')!r} cause={desc.get('cause')!r}"
    )
    got = json.loads(desc["output"])
    want = {
        "integer": 907,
        "exponent": -350,
        "fraction": 0.25,
        "already": 64,
        "yes": 1,
        "no": 0,
        "summed": 907.25,
        "kind": "number",
    }
    assert got == want, f"$number produced {got!r}, expected {want!r}"
    as_bool = [k for k in ("yes", "no") if isinstance(got[k], bool)]
    assert not as_bool, f"$number of a boolean came back as a JSON boolean for {as_bool!r}: {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
