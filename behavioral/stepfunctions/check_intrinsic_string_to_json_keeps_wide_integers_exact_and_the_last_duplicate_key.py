"""intrinsic-string-to-json-keeps-wide-integers-exact-and-the-last-duplicate-key."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-string-to-json-keeps-wide-integers-exact-and-the-last-duplicate-key"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_FIELDS = ("past_2_53", "wide", "negative_zero", "exponent", "one_point_zero", "twin_keys",
           "surrogate_pair")
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    budget = cap_s if left is None else min(cap_s, max(left - 20.0, 5.0))
    return time.monotonic() + budget


def _delete_machine(ctx, sfn, machine_arn: str) -> None:
    """Delete the machine and wait until it is DELETING or gone, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=machine_arn)
    end = _deadline(ctx, 60.0)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=machine_arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        if time.monotonic() > end:
            raise AssertionError(f"state machine is still {status!r} after its delete")
        time.sleep(1)


def _stop_if_running(sfn, execution_arn: str) -> None:
    if sfn.describe_execution(executionArn=execution_arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=execution_arn, error="sim2real.cleanup")


def _create_machine(ctx, sfn, role_arn: str, definition: dict) -> str:
    """A STANDARD machine; retries only while the new role's trust propagates."""
    name = ctx.unique_name("sim2real-s2j-edge-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
            continue
        ctx.on_cleanup(_teardown(lambda a=arn: _delete_machine(ctx, sfn, a),
                                 "StateMachineDoesNotExist"))
        return arn
    raise AssertionError("state machine was never created")


def _typed(text: str):
    """Parse JSON text keeping each number's kind and digits, so 1.0 never reads as 1."""
    return json.loads(text, parse_int=lambda s: ("int", s), parse_float=lambda s: ("float", s))


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.StringToJson keeps integers past 2^53 and past 64 bits exact, reads -0 as 0, 1E2 as
    100.0 and 1.0 as a fractional number, keeps the last of two duplicate keys and joins an
    escaped surrogate pair into one character.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-s2j-edge-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Description="sim2real Pass-only state machine role",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    parameters = {f"{f}.$": f"States.StringToJson($.text.{f})" for f in _FIELDS}
    definition = {
        "StartAt": "Decode",
        "States": {"Decode": {"Type": "Pass", "Parameters": parameters, "End": True}},
    }
    machine = _create_machine(ctx, sfn, role_arn, definition)

    token = ctx.unique_name("t-")
    texts = {
        "past_2_53": str(2 ** 53 + 1),
        "wide": "123456789012345678901234567890",
        "negative_zero": "-0",
        "exponent": "1E2",
        "one_point_zero": "1.0",
        "twin_keys": '{"a": 1, "a": "' + token + '"}',
        "surrogate_pair": '"\\ud83d\\ude00"',
    }
    execution_arn = sfn.start_execution(
        stateMachineArn=machine, input=json.dumps({"text": texts}))["executionArn"]
    ctx.on_cleanup(_teardown(lambda e=execution_arn: _stop_if_running(sfn, e),
                             "ExecutionDoesNotExist"))
    end = _deadline(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > end:
            raise AssertionError("the execution is still RUNNING")
        time.sleep(1)

    assert desc["status"] == "SUCCEEDED", (
        f"StringToJson over edge texts ended {desc['status']!r}: error={desc.get('error')!r} "
        f"cause={desc.get('cause')!r}"
    )
    out = _typed(desc["output"])
    expected = {
        "past_2_53": ("int", str(2 ** 53 + 1)),
        "wide": ("int", "123456789012345678901234567890"),
        "negative_zero": ("int", "0"),
        "exponent": ("float", "100.0"),
        "one_point_zero": ("float", "1.0"),
        "twin_keys": {"a": token},
        "surrogate_pair": "\U0001F600",
    }
    for field in _FIELDS:
        assert out.get(field) == expected[field], (
            f"StringToJson({texts[field]!r}) gave {out.get(field)!r}, expected {expected[field]!r}"
        )
    assert sorted(out) == sorted(_FIELDS), f"output keys were {sorted(out)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
