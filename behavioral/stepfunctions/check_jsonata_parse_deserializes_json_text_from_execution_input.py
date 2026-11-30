"""jsonata-parse-deserializes-json-text-from-execution-input."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-parse-deserializes-json-text-from-execution-input"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_ASSUME_BY_STATES = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})

_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "Decode",
    "States": {
        "Decode": {
            "Type": "Pass",
            "Output": {
                "value": "{% $parse($states.input.text) %}",
                "kind": "{% $type($parse($states.input.text)) %}",
            },
            "End": True,
        },
    },
}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _ignoring(undo, *gone_codes):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _drop_machine(sfn, arn, budget_s):
    """Delete the machine and wait until it no longer describes, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    stop = time.monotonic() + budget_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"state machine still describable {budget_s:.0f}s after delete")
        time.sleep(2)


def _finished(ctx, sfn, execution_arn):
    """Describe the execution until it leaves RUNNING, within the check's remaining time."""
    stop = time.monotonic() + max(15.0, _time_left(ctx) - 45.0)
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > stop:
            raise AssertionError("execution still RUNNING when the wait ran out")
        time.sleep(1)


def _delete_role_once_machines_gone(sfn, iam, role_name, machines):
    """Delete the role only when none of its state machines still describes; else keep it."""
    for arn in machines:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                raise
            continue
        raise AssertionError("role kept: a state machine using it is still being deleted")
    iam.delete_role(RoleName=role_name)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """$parse in a JSONata Pass state turns JSON text from the execution input into the value it
    encodes, whitespace-indented or compact, object or scalar, and $type reports the decoded type.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role_name = ctx.unique_name("sim2real-sfn-parse-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_ASSUME_BY_STATES,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    machines = []
    ctx.on_cleanup(_ignoring(
        lambda: _delete_role_once_machines_gone(sfn, iam, role_name, machines), "NoSuchEntity"))

    # A just-created role can be refused for a few seconds until IAM propagates it.
    for attempt in range(10):
        try:
            machine = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-sfn-parse-"), definition=json.dumps(_DEFINITION),
                roleArn=role_arn, type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    machines.append(machine)
    ctx.on_cleanup(_ignoring(lambda: _drop_machine(sfn, machine, 40.0), "StateMachineDoesNotExist"))

    marker = ctx.unique_name("ord-")
    order = {
        "order": marker,
        "lines": [{"sku": f"{marker}-a", "qty": 2}, {"sku": f"{marker}-b", "qty": 5.5}],
        "gift": False,
        "note": None,
    }
    cases = [
        ("compact object", json.dumps(order, separators=(",", ":")), order, "object"),
        ("indented object", json.dumps(order, indent=2), order, "object"),
        ("number text", "37", 37, "number"),
        ("string text", json.dumps(marker), marker, "string"),
    ]
    for label, text, want_value, want_kind in cases:
        started = sfn.start_execution(stateMachineArn=machine, input=json.dumps({"text": text}))
        desc = _finished(ctx, sfn, started["executionArn"])
        assert desc["status"] == "SUCCEEDED", (
            f"{label}: execution ended {desc['status']!r}, error={desc.get('error')!r} "
            f"cause={desc.get('cause')!r}"
        )
        out = json.loads(desc["output"])
        assert out["value"] == want_value, (
            f"{label}: $parse of {text!r} gave {out['value']!r}, expected {want_value!r}"
        )
        assert out["kind"] == want_kind, (
            f"{label}: $type of the parsed value was {out['kind']!r}, expected {want_kind!r}"
        )

    # Deleting a state machine finishes in the background; the role must outlive it.
    _drop_machine(sfn, machine, max(30.0, _time_left(ctx) - 60.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
