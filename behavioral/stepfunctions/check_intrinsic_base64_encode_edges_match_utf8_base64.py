"""intrinsic-base64-encode-edges-match-utf8-base64."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-base64-encode-edges-match-utf8-base64"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _undo(fn, *gone):
    """A cleanup that runs ``fn`` and raises unless the error is one of the ``gone`` codes."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return call


def _seconds(ctx, cap: float) -> float:
    """A wait bound under the check's remaining budget, never below 10 s."""
    left = ctx.time_left()
    return cap if left is None else max(10.0, min(cap, left - 30.0))


def _new_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-sfn-intr-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _drop_machine(ctx, sfn, arn: str, cap: float) -> None:
    """Delete the state machine and wait, backing off, until a read no longer finds it."""
    _undo(lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist")()
    limit = _seconds(ctx, cap)
    deadline = time.monotonic() + limit
    pause = 1.0
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still readable {limit:.0f}s after its delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _new_machine(ctx, sfn, role_arn: str, definition: dict) -> str:
    name = ctx.unique_name("sim2real-sfn-intr-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name,
                definition=json.dumps(definition),
                roleArn=role_arn,
                type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A role created moments ago may not yet be assumable by the service.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(lambda a=arn: _drop_machine(ctx, sfn, a, 60.0))
    return arn


def _finished(ctx, sfn, machine_arn: str, payload) -> dict:
    """Start one execution and return its description once it leaves RUNNING."""
    run_arn = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps(payload))[
        "executionArn"
    ]
    deadline = time.monotonic() + _seconds(ctx, 90.0)
    while True:
        desc = sfn.describe_execution(executionArn=run_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {_seconds(ctx, 90.0):.0f}s")
        time.sleep(1)


_SAMPLES = {
    "empty": "",
    "one": "a",
    "two": "ab",
    "three": "abc",
    "latin": "é",
    "cjk": "日本語",
    "emoji": "\U0001f600",
    "at_limit": "q" * 10000,
}


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """States.Base64Encode yields the standard padded Base64 of the string's UTF-8 bytes at each
    edge: the empty string, one to three bytes of padding, multi-byte characters, 10,000 chars.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role_arn = _new_role(ctx, iam)
    params = {f"{key}.$": f"States.Base64Encode($.{key})" for key in _SAMPLES}
    definition = {
        "StartAt": "Encode",
        "States": {"Encode": {"Type": "Pass", "Parameters": params, "End": True}},
    }
    machine = _new_machine(ctx, sfn, role_arn, definition)

    desc = _finished(ctx, sfn, machine, _SAMPLES)
    assert desc["status"] == "SUCCEEDED", (
        f"execution ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])
    assert sorted(out) == sorted(_SAMPLES), f"output keys {sorted(out)!r}"
    for key, text in _SAMPLES.items():
        want = base64.b64encode(text.encode("utf-8")).decode("ascii")
        got = out[key]
        assert got == want, (
            f"Base64Encode of {key} ({len(text)} chars) gave {got[:60]!r}, want {want[:60]!r}"
        )
        assert base64.b64decode(got, validate=True).decode("utf-8") == text, (
            f"the encoding of {key} does not decode back to its input"
        )

    # Deleting a STANDARD state machine completes asynchronously; its role is removed only after.
    _drop_machine(ctx, sfn, machine, 240.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
