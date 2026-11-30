"""jsonata-exists-function-distinguishes-absent-from-falsy-values."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-exists-function-distinguishes-absent-from-falsy-values"
GROUP = "jsonata_functions"
SERVICES = ["stepfunctions"]

_STATES_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}

_RECORD = {
    "name": "widget",
    "zero": 0,
    "off": False,
    "nil": None,
    "blank": "",
    "order": {"line": {"qty": 4}},
}

# Each probe is a path into the input; True means the path names a value that is present.
_PROBES = {
    "name": ("$states.input.name", True),
    "zero": ("$states.input.zero", True),
    "off": ("$states.input.off", True),
    "nil": ("$states.input.nil", True),
    "blank": ("$states.input.blank", True),
    "deep": ("$states.input.order.line.qty", True),
    "missing": ("$states.input.colour", False),
    "deepMissingLeaf": ("$states.input.order.line.price", False),
    "deepMissingParent": ("$states.input.shipment.line.qty", False),
}

_MACHINE = {
    "QueryLanguage": "JSONata",
    "StartAt": "Probe",
    "States": {
        "Probe": {
            "Type": "Pass",
            "Output": {key: f"{{% $exists({path}) %}}" for key, (path, _) in _PROBES.items()},
            "End": True,
        }
    },
}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *gone_codes):
    """Wrap ``undo`` for ctx.on_cleanup: a not-found code means done, any other error raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return call


def _remove_machine(sfn, arn, budget_s):
    """Delete the machine and poll until it is gone or idle in DELETING, before its role."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        # A DELETING machine whose executions have all completed runs nothing as its role.
        running = sfn.list_executions(
            stateMachineArn=arn, statusFilter="RUNNING", maxResults=1
        )["executions"]
        if status == "DELETING" and not running:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still listed {budget_s:.0f}s after its delete")
        time.sleep(2)


def _halt(sfn, arn):
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """JSONata $exists is true for every present value, null, false, 0 and '' included, and
    false for a missing field or a path through a missing parent, at any depth.
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role_name = ctx.unique_name("sim2real-existsfn-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_STATES_TRUST),
        Description="sim2real role assumed by a Pass-state machine",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    # Until IAM propagates the role, the create may be refused; bounded retry on that code only.
    machine = None
    for attempt in range(10):
        try:
            machine = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-existsfn-"),
                definition=json.dumps(_MACHINE),
                roleArn=role_arn,
                type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(
        _teardown(
            lambda arn=machine: _remove_machine(sfn, arn, max(10.0, _time_left(ctx) - 20)),
            "StateMachineDoesNotExist",
        )
    )

    execution = sfn.start_execution(
        stateMachineArn=machine,
        name=ctx.unique_name("sim2real-existsfn-run-"),
        input=json.dumps(_RECORD),
    )["executionArn"]
    ctx.on_cleanup(_teardown(lambda arn=execution: _halt(sfn, arn), "ExecutionDoesNotExist"))

    deadline = time.monotonic() + max(15.0, min(120.0, _time_left(ctx) - 60))
    while True:
        desc = sfn.describe_execution(executionArn=execution)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"execution never left RUNNING before its deadline: {desc!r}")
        time.sleep(1)

    assert desc["status"] == "SUCCEEDED", (
        f"execution ended {desc['status']!r}: error {desc.get('error')!r}, "
        f"cause {desc.get('cause')!r}"
    )
    answers = json.loads(desc["output"])
    expected = {key: present for key, (_, present) in _PROBES.items()}
    wrong = {
        key: {"path": _PROBES[key][0], "expected": want, "got": answers.get(key)}
        for key, want in expected.items()
        if answers.get(key) is not want
    }
    assert not wrong, f"$exists answered differently from the documented result: {wrong!r}"
    assert set(answers) == set(expected), (
        f"output fields were {sorted(answers)!r}, expected exactly {sorted(expected)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
