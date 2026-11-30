"""base64-encode-pads-and-encodes-utf8-with-the-standard-alphabet."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "base64-encode-pads-and-encodes-utf8-with-the-standard-alphabet"
GROUP = "intrinsic_functions"
SERVICES = ["stepfunctions"]

# Each sample exercises one encoding property: padding of two, one and zero characters,
# the '+' and '/' symbols of the standard alphabet, and multi-byte UTF-8 text.
_SAMPLES = {
    "pad_two": "Wqxz",
    "pad_one": "Wq",
    "pad_none": "Wqx",
    "plus_symbol": ">>>",
    "slash_symbol": "?>?",
    "multibyte": "naïve ☃ 日本",
}

_STATES_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _wait_budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 20.0))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _machine_role(ctx) -> str:
    """A role Step Functions may assume; Pass states need no permissions."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-b64enc-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_STATES_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _delete_machine_and_wait(sfn, arn: str, budget_s: float = 45.0) -> None:
    """Delete the machine and poll until it reads DELETING or is gone, before its role goes."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine not DELETING {budget_s:.0f}s after delete")
        time.sleep(2.0)


def _create_machine(ctx, sfn, definition: dict, role_arn: str) -> str:
    """Create a STANDARD machine, retrying while the new role's trust is not yet visible."""
    name = ctx.unique_name("sim2real-b64enc-sm-")
    last = None
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            last = exc
            time.sleep(min(2.0 * (attempt + 1), 8.0))
            continue
        ctx.on_cleanup(lambda a=arn: _delete_machine_and_wait(sfn, a))
        return arn
    raise AssertionError(f"CreateStateMachine refused the new role after 10 attempts: {last!r}")


def _finish(ctx, sfn, machine_arn: str, payload: dict) -> dict:
    exec_arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("b64enc-run-"),
        input=json.dumps(payload),
    )["executionArn"]
    budget = _wait_budget(ctx, 90.0)
    deadline = time.monotonic() + budget
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {budget:.0f}s")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """States.Base64Encode emits RFC 4648 standard-alphabet Base64 of the string's UTF-8 bytes,
    padded with '=' to a multiple of four, and States.Base64Decode restores the original text.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _machine_role(ctx)
    encode = {k: f"States.Base64Encode($.text.{k})" for k in _SAMPLES}
    decode = {k: f"States.Base64Decode($.encoded.{k})" for k in _SAMPLES}
    definition = {
        "StartAt": "Encode",
        "States": {
            "Encode": {
                "Type": "Pass",
                "Parameters": {f"{k}.$": v for k, v in encode.items()},
                "ResultPath": "$.encoded",
                "Next": "Decode",
            },
            "Decode": {
                "Type": "Pass",
                "Parameters": {f"{k}.$": v for k, v in decode.items()},
                "ResultPath": "$.decoded",
                "End": True,
            },
        },
    }
    machine_arn = _create_machine(ctx, sfn, definition, role_arn)

    desc = _finish(ctx, sfn, machine_arn, {"text": _SAMPLES})
    assert desc["status"] == "SUCCEEDED", (
        f"execution ended {desc['status']!r}: error={desc.get('error')!r} "
        f"cause={desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])

    expected = {k: base64.b64encode(v.encode("utf-8")).decode("ascii") for k, v in _SAMPLES.items()}
    assert out["encoded"] == expected, (
        f"Base64Encode results {out['encoded']!r} differ from standard Base64 of the UTF-8 "
        f"bytes {expected!r}"
    )
    pads = {k: len(v) - len(v.rstrip("=")) for k, v in out["encoded"].items()}
    assert (pads["pad_two"], pads["pad_one"], pads["pad_none"]) == (2, 1, 0), (
        f"padding counts for 4, 2 and 3 byte inputs were {pads!r}"
    )
    assert "+" in out["encoded"]["plus_symbol"] and "/" in out["encoded"]["slash_symbol"], (
        f"expected the standard '+' and '/' symbols, got {out['encoded']['plus_symbol']!r} "
        f"and {out['encoded']['slash_symbol']!r}"
    )
    assert out["decoded"] == _SAMPLES, (
        f"Base64Decode of the encoded values returned {out['decoded']!r}, not {_SAMPLES!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
