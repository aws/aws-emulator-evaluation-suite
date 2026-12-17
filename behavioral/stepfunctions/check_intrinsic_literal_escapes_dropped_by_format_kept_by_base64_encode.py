"""intrinsic-literal-escapes-dropped-by-format-kept-by-base64-encode."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-literal-escapes-dropped-by-format-kept-by-base64-encode"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

# A quoted literal holding an escaped quote, braces and backslash, and a comma inside the quotes.
_LITERAL = r"it\'s \{braced\} a\\b, c"
_DEFINITION = {
    "StartAt": "Encode",
    "States": {
        "Encode": {
            "Type": "Pass",
            "Parameters": {
                "formatted.$": f"States.Format('{_LITERAL}')",
                "encodedFormatted.$": f"States.Base64Encode(States.Format('{_LITERAL}'))",
                "encodedLiteral.$": f"States.Base64Encode('{_LITERAL}')",
                "encodedPath.$": "States.Base64Encode($.text)",
                "pieces.$": "States.ArrayLength(States.Array('a,b', 'c'))",
                "keepsComma.$": "States.ArrayContains(States.Array('a,b', 'c'), 'a,b')",
                "splitsComma.$": "States.ArrayContains(States.Array('a,b', 'c'), 'a')",
            },
            "End": True,
        }
    },
}
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
def _within(ctx, cap_s: float) -> float:
    """``cap_s``, shortened so a wait ends before the runner's own budget does."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 20.0))


def _role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-sfn-esc-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def _drop() -> None:
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_drop)
    return arn


def _gone(ctx, sfn, arn: str, cap_s: float) -> None:
    """Delete the machine and wait until a describe no longer finds it, so its role outlives it."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    stop = time.monotonic() + _within(ctx, cap_s)
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError("state machine still described after its delete")
        time.sleep(2)


def _machine(ctx, sfn, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-sfn-esc-")
    for attempt in range(7):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(_DEFINITION), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # The new role's trust policy takes a few seconds to become assumable.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 6:
                raise
            time.sleep(1.5 * (attempt + 1))
    # Held: if the machine is still deleting, its role must stay.
    ctx.on_cleanup(lambda m=arn: _gone(ctx, sfn, m, 50.0), holds_earlier=True)
    return arn




def _execute(ctx, sfn, machine: str, payload: dict) -> dict:
    run_arn = sfn.start_execution(
        stateMachineArn=machine, name=ctx.unique_name("run-"), input=json.dumps(payload)
    )["executionArn"]
    stop = time.monotonic() + _within(ctx, 90.0)
    while True:
        desc = sfn.describe_execution(executionArn=run_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > stop:
            raise AssertionError(f"execution with input {payload!r} never left RUNNING")
        time.sleep(1)


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An escaped quote keeps an intrinsic's quoted literal open and a quoted comma stays in one
    argument; States.Format drops the escape backslashes, while Base64Encode encodes them as written.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _machine(ctx, sfn, _role(ctx, ctx.client("iam")))

    unescaped = "it's {braced} a\\b, c"
    desc = _execute(ctx, sfn, machine, {"text": unescaped})
    assert desc["status"] == "SUCCEEDED", (
        f"execution ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])
    assert out["formatted"] == unescaped, (
        f"States.Format of the escaped literal gave {out['formatted']!r}, want {unescaped!r}"
    )
    assert out["encodedFormatted"] == out["encodedPath"] == _b64(unescaped), (
        f"Base64Encode of the formatted literal {out['encodedFormatted']!r} and of the same text by "
        f"path {out['encodedPath']!r} must both be {_b64(unescaped)!r}"
    )
    raw = base64.b64decode(out["encodedLiteral"]).decode("utf-8")
    assert raw == _LITERAL, (
        f"Base64Encode of the literal itself encoded {raw!r}, want the literal as written {_LITERAL!r}"
    )
    assert (out["pieces"], out["keepsComma"], out["splitsComma"]) == (2, True, False), (
        "States.Array('a,b', 'c') must hold two strings, the first 'a,b': got length "
        f"{out['pieces']!r}, contains 'a,b' {out['keepsComma']!r}, contains 'a' {out['splitsComma']!r}"
    )

    # A STANDARD machine finishes deleting in the background; wait here, where the budget allows.
    _gone(ctx, sfn, machine, 240.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
