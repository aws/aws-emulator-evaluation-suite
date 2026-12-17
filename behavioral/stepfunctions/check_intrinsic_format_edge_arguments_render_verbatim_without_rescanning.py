"""intrinsic-format-edge-arguments-render-verbatim-without-rescanning."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-format-edge-arguments-render-verbatim-without-rescanning"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}

_DEFINITION = {
    "StartAt": "Compose",
    "States": {
        "Compose": {
            "Type": "Pass",
            "Parameters": {
                "blank.$": "States.Format('[{}]', $.blank)",
                "alone.$": "States.Format('{}', $.blank)",
                "hollow.$": "States.Format('[{}]', $.hollow)",
                "single.$": "States.Format('<{}>', $.single)",
                "astral.$": "States.Format('{}|{}', $.astral, $.accent)",
                "slots.$": "States.Format('{}+{}', $.slots, $.tail)",
                "quoted.$": "States.Format('={}', $.quoted)",
            },
            "End": True,
        },
    },
}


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
    name = ctx.unique_name("sim2real-sfn-fmte-")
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


def _launch(ctx, sfn, role_arn: str) -> str:
    """CreateStateMachine, retried with backoff until IAM makes the new role assumable."""
    name = ctx.unique_name("sim2real-sfn-fmte-")
    pause = 1.0
    for attempt in range(10):
        try:
            machine = sfn.create_state_machine(
                name=name, definition=json.dumps(_DEFINITION), roleArn=role_arn, type="STANDARD",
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.Format renders an empty-string, empty-array, one-element-array and astral argument as
    their text, and never re-reads {} or quote characters that an argument value carries.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _states_role(ctx, ctx.client("iam"))
    machine = _launch(ctx, sfn, role_arn)

    tail = ctx.unique_name("z")
    payload = {
        "blank": "",
        "hollow": [],
        "single": ["\u00e9"],
        "astral": "\U0001F600",
        "accent": "\u00e9",
        "slots": "{}",
        "tail": tail,
        "quoted": "it's \"q\" \\",
    }
    done = _conclude(ctx, sfn, machine, payload)
    assert done["status"] == "SUCCEEDED", (
        f"formatting edge arguments ended {done['status']!r}: error={done.get('error')!r} "
        f"cause={done.get('cause')!r}"
    )
    want = {
        "blank": "[]",
        "alone": "",
        "hollow": "[[]]",
        "single": '<["\u00e9"]>',
        "astral": "\U0001F600|\u00e9",
        "slots": f"{{}}+{tail}",
        "quoted": "=it's \"q\" \\",
    }
    out = json.loads(done["output"])
    for key, text in want.items():
        assert out.get(key) == text, f"{key} rendered {out.get(key)!r}, expected {text!r}"
    assert set(out) == set(want), f"output keys were {sorted(out)!r}, expected {sorted(want)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
