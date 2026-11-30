"""jsonata-join-concatenates-input-strings-with-and-without-separator."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-join-concatenates-input-strings-with-and-without-separator"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_STATES_MAY_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _tolerate_gone(op, *absent_codes):
    """A teardown that re-raises every error except the resource's own not-found codes."""

    def teardown() -> None:
        try:
            op()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return teardown


def _remove_machine(sfn, arn, wait_s):
    """Delete the machine and poll its description away before the role goes."""
    sfn.delete_state_machine(stateMachineArn=arn)
    end = time.monotonic() + wait_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError(f"state machine still describable after {wait_s:.0f}s")
        time.sleep(2)


def _execute(ctx, sfn, machine, payload):
    """Start an execution and return DescribeExecution once it has stopped running."""
    arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(payload))["executionArn"]
    end = time.monotonic() + max(15.0, _time_left(ctx) - 45.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > end:
            raise AssertionError(f"execution for {payload!r} was still RUNNING at the deadline")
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """JSONata $join concatenates an input array of strings with the given separator, or with
    none when it is omitted; one element or a lone string comes back as is, an empty array as "".

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-sfn-join-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_STATES_MAY_ASSUME,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    machines = []
    ctx.on_cleanup(_tolerate_gone(
        lambda: _delete_role_once_machines_gone(sfn, iam, role, machines), "NoSuchEntity"))

    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": "Glue",
        "States": {
            "Glue": {
                "Type": "Pass",
                "Output": {
                    "separated": "{% $join($states.input.parts, $states.input.sep) %}",
                    "plain": "{% $join($states.input.parts) %}",
                },
                "End": True,
            },
        },
    }
    # Until IAM propagates the new role, CreateStateMachine can refuse to assume it.
    for attempt in range(10):
        try:
            machine = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-sfn-join-"), definition=json.dumps(definition),
                roleArn=role_arn, type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    machines.append(machine)
    ctx.on_cleanup(_tolerate_gone(lambda: _remove_machine(sfn, machine, 40.0),
                                  "StateMachineDoesNotExist"))

    stem = ctx.unique_name("seg-")
    words = [f"{stem}{i}" for i in range(3)]
    cases = [
        (words, " | ", " | ".join(words), "".join(words)),
        ([words[1]], "+", words[1], words[1]),
        ([], "+", "", ""),
        (stem, "+", stem, stem),
    ]
    for parts, sep, want_separated, want_plain in cases:
        desc = _execute(ctx, sfn, machine, {"parts": parts, "sep": sep})
        assert desc["status"] == "SUCCEEDED", (
            f"$join over {parts!r} ended {desc['status']!r}: {desc.get('error')!r} "
            f"{desc.get('cause')!r}"
        )
        out = json.loads(desc["output"])
        assert out["separated"] == want_separated, (
            f"$join({parts!r}, {sep!r}) gave {out['separated']!r}, expected {want_separated!r}"
        )
        assert out["plain"] == want_plain, (
            f"$join({parts!r}) without a separator gave {out['plain']!r}, expected {want_plain!r}"
        )

    # Deleting a state machine finishes in the background; the role must outlive it.
    _remove_machine(sfn, machine, max(30.0, _time_left(ctx) - 60.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
