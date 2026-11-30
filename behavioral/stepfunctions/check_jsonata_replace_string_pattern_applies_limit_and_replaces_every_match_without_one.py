"""jsonata-replace-string-pattern-applies-limit-and-replaces-every-match-without-one."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-replace-string-pattern-applies-limit-and-replaces-every-match-without-one"
GROUP = "jsonata_functions"
SERVICES = ["stepfunctions"]

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})

# each output field applies $replace to the execution input's text, pattern and replacement
_FIELDS = {
    "every": "{% $replace($states.input.text, $states.input.find, $states.input.put) %}",
    "first_two": "{% $replace($states.input.text, $states.input.find, $states.input.put, 2) %}",
    "none": "{% $replace($states.input.text, $states.input.find, $states.input.put, 0) %}",
    "absent": "{% $replace($states.input.text, 'zz', $states.input.put) %}",
}


def _swallow_missing(undo, *missing: str):
    """Run ``undo``; only the listed not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _bounded(ctx, want: float) -> float:
    """Seconds to wait: ``want``, capped by the time left, with a floor of five."""
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 20.0))


_GENERATED_ID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _replace_machine(ctx) -> tuple[str, str]:
    """A STANDARD JSONata machine whose Pass state emits the four $replace results."""
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-repl-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_TRUST, Description="sim2real replace machine role",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_swallow_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    definition = {"QueryLanguage": "JSONata", "StartAt": "Swap",
                  "States": {"Swap": {"Type": "Pass", "Output": _FIELDS, "End": True}}}
    name = ctx.unique_name("sim2real-repl-")
    for attempt in range(1, 11):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # the new role can take a few seconds before the service may assume it
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 10:
                raise
            time.sleep(min(2.0 * attempt, 10.0))
    assert arn == f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{name}", (
        f"CreateStateMachine's ARN does not end in stateMachine:{name} under this account and Region"
    )
    ctx.on_cleanup(_swallow_missing(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                                    "StateMachineDoesNotExist"))
    return arn, name


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """JSONata $replace with a string pattern replaces every match, only the first N with a limit,
    none with a limit of 0, and returns the text unchanged when the pattern does not occur.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    sm_arn, sm_name = _replace_machine(ctx)

    text, find, put = "red-green-blue-gold", "-", " + "
    started = sfn.start_execution(
        stateMachineArn=sm_arn, input=json.dumps({"text": text, "find": find, "put": put}),
    )
    exec_arn = started["executionArn"]
    exec_shape = re.escape(f"arn:aws:states:{ctx.region}:{ctx.account}:execution:{sm_name}:") + _GENERATED_ID
    assert re.fullmatch(exec_shape, exec_arn), (
        f"StartExecution's ARN is not execution:{sm_name}:<generated uuid> under this account and Region"
    )

    deadline = time.monotonic() + _bounded(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} when the wait ran out")
        time.sleep(1.0)

    assert desc["status"] == "SUCCEEDED", (
        f"expected SUCCEEDED, got {desc['status']!r} error={desc.get('error')!r} "
        f"cause={desc.get('cause')!r}"
    )
    expected = {
        "every": text.replace(find, put),
        "first_two": text.replace(find, put, 2),
        "none": text,
        "absent": text,
    }
    got = json.loads(desc["output"])
    assert got == expected, f"expected output {expected!r}, got {got!r}"

    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn)
    exits = [ev["stateExitedEventDetails"] for page in pages for ev in page["events"]
             if ev["type"] == "PassStateExited"]
    assert len(exits) == 1, f"expected one PassStateExited event, got {len(exits)}"
    assert exits[0]["name"] == "Swap", f"the exited state is {exits[0]['name']!r}, expected 'Swap'"
    assert json.loads(exits[0]["output"]) == expected, (
        f"the state's recorded output is {exits[0]['output']!r}, expected {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
