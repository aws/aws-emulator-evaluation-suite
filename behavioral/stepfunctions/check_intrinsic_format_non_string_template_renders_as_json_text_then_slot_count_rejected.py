"""intrinsic-format-non-string-template-renders-as-json-text-then-slot-count-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-format-non-string-template-renders-as-json-text-then-slot-count-rejected"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}

def _compose(expression: str) -> dict:
    return {
        "StartAt": "Compose",
        "States": {
            "Compose": {"Type": "Pass", "Parameters": {"line.$": expression}, "Next": "After"},
            "After": {"Type": "Pass", "End": True},
        },
    }


_WITH_ARG = _compose("States.Format($.tpl, $.arg)")
_NO_ARG = _compose("States.Format($.tpl)")


def _quiet(call, *gone_codes: str):
    """A teardown that treats only ``gone_codes`` as already deleted and raises on anything else."""

    def undo() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return undo


def _states_role(ctx, iam) -> str:
    """An execution role trusted by Step Functions with no permissions: Pass states need none."""
    name = ctx.unique_name("sim2real-sfn-fmtw-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_quiet(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _retire(sfn, machine: str) -> None:
    """Delete the machine, then read it until it is gone or DELETING, so its role outlives it."""
    _quiet(lambda: sfn.delete_state_machine(stateMachineArn=machine), "StateMachineDoesNotExist")()
    for _ in range(20):
        try:
            if sfn.describe_state_machine(stateMachineArn=machine)["status"] != "ACTIVE":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(2)
    raise AssertionError("state machine still ACTIVE after 20 reads following its delete")


def _launch(ctx, sfn, role_arn: str, definition: dict) -> str:
    """CreateStateMachine, retried with backoff until IAM makes the new role assumable."""
    name = ctx.unique_name("sim2real-sfn-fmtw-")
    pause = 1.0
    for attempt in range(10):
        try:
            machine = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
            continue
        ctx.on_cleanup(lambda m=machine: _retire(sfn, m))
        return machine
    raise AssertionError("CreateStateMachine never accepted the role")


def _stop_if_running(sfn, execution: str) -> None:
    if sfn.describe_execution(executionArn=execution)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=execution, error="sim2real.cleanup")


def _conclude(ctx, sfn, machine: str, payload: dict) -> dict:
    """Start one execution and read DescribeExecution until it leaves RUNNING."""
    execution = sfn.start_execution(stateMachineArn=machine, name=ctx.unique_name("x-"),
                                    input=json.dumps(payload))["executionArn"]
    ctx.on_cleanup(lambda e=execution: _stop_if_running(sfn, e))
    limit = max(20.0, min(120.0, (ctx.time_left() or 900.0) - 60.0))
    deadline = time.monotonic() + limit
    while True:
        desc = sfn.describe_execution(executionArn=execution)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {limit:.0f}s")
        time.sleep(1)


def _entry_ids(sfn, execution: str) -> dict:
    """The history event id at which each state was first entered, by state name."""
    ids: dict = {}
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=execution):
        for event in page["events"]:
            entered = event.get("stateEnteredEventDetails")
            if entered:
                ids.setdefault(entered["name"], event["id"])
    return ids


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.Format reads a non-string template as its JSON text: an array template fills its {},
    a null or boolean one renders alone, and given an argument it fails as a slot-count mismatch.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _states_role(ctx, ctx.client("iam"))
    with_arg = _launch(ctx, sfn, role_arn, _WITH_ARG)
    no_arg = _launch(ctx, sfn, role_arn, _NO_ARG)

    word = ctx.unique_name("w")
    controls = (
        (with_arg, "array argument", {"tpl": "v={}", "arg": [1, word]}, f'v=[1,"{word}"]'),
        # An object argument renders as key=value pairs in braces, not as JSON text.
        (with_arg, "object argument", {"tpl": "v={}", "arg": {"k": word, "n": None}},
         f"v={{k={word}, n=null}}"),
        (with_arg, "array template", {"tpl": ["v={}"], "arg": word}, f'["v={word}"]'),
        (no_arg, "lone null template", {"tpl": None}, "null"),
        (no_arg, "lone boolean template", {"tpl": True}, "true"),
    )
    for machine, label, payload, text in controls:
        good = _conclude(ctx, sfn, machine, payload)
        assert good["status"] == "SUCCEEDED", (
            f"the {label} ended {good['status']!r}: error={good.get('error')!r} "
            f"cause={good.get('cause')!r}"
        )
        assert json.loads(good["output"]) == {"line": text}, (
            f"the {label} rendered {good['output']!r}, expected {text!r}"
        )

    for label, template in (("null template", None), ("boolean template", True)):
        bad = _conclude(ctx, sfn, with_arg, {"tpl": template, "arg": word})
        assert bad["status"] == "FAILED", f"the {label} with an argument ended {bad['status']!r}"
        entered = _entry_ids(sfn, bad["executionArn"])
        assert "Compose" in entered and "After" not in entered, (
            f"the {label} entered {sorted(entered)!r}"
        )
        got = (bad.get("error"), bad.get("cause"))
        want = (
            "States.Runtime",
            f"An error occurred while executing the state 'Compose' (entered at the event id "
            f"#{entered['Compose']}). There was an error while evaluating the intrinsic function: "
            "States.Format($.tpl, $.arg). Invalid arguments in States.Format: "
            "number of arguments do not match the occurrences of {}.",
        )
        assert got == want, f"the {label} failed with {got!r}, expected {want!r}"
        assert bad.get("output") is None, f"the {label} produced {bad.get('output')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
