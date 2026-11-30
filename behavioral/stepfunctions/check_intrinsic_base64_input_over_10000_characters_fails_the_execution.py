"""intrinsic-base64-input-over-10000-characters-fails-the-execution."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-base64-input-over-10000-characters-fails-the-execution"
GROUP = "intrinsic-functions"
SERVICES = ["stepfunctions"]

_ASSUME = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "states.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)

# A Choice picks the intrinsic, so one express workflow serves every case.
_FLOW = json.dumps(
    {
        "StartAt": "Pick",
        "States": {
            "Pick": {
                "Type": "Choice",
                "Choices": [{"Variable": "$.op", "StringEquals": "decode", "Next": "Decode"}],
                "Default": "Encode",
            },
            "Encode": {
                "Type": "Pass",
                "Parameters": {"value.$": "States.Base64Encode($.text)"},
                "End": True,
            },
            "Decode": {
                "Type": "Pass",
                "Parameters": {"value.$": "States.Base64Decode($.text)"},
                "End": True,
            },
        },
    }
)


def _time_left(ctx) -> float:
    """Seconds the runner leaves this check, or 300 s outside a runner's budget."""
    left = ctx.time_left()
    return 300.0 if left is None else left


def _ignore_missing(undo, *codes: str):
    """Run ``undo``; the named not-found codes mean already gone, anything else raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _retire(sfn, arn: str, ctx) -> None:
    """Delete the workflow and wait until it is deleting or gone, before its role is removed."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + max(10.0, min(60.0, _time_left(ctx) - 5))
    while True:
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"workflow not deleting after its delete call: {arn}")
        time.sleep(2)


def _run(sfn, arn: str, op: str, text: str) -> dict:
    return sfn.start_sync_execution(
        stateMachineArn=arn, input=json.dumps({"op": op, "text": text})
    )


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """States.Base64Encode and States.Base64Decode take input of up to 10,000 characters:
    at the limit both produce the exact result, and input past it fails the execution.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-sfn-b64cap-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUME, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-b64cap-")
    arn = None
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name,
                definition=_FLOW,
                roleArn=role_arn,
                type="EXPRESS",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # The service cannot assume a role this new until IAM has propagated it.
            if (
                exc.response["Error"]["Code"] != "AccessDeniedException"
                or attempt == 9
                or _time_left(ctx) < 60
            ):
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda a=arn: _retire(sfn, a, ctx))

    plain = "Mx7" * 3333 + "k"  # 10,000 characters
    ok = _run(sfn, arn, "encode", plain)
    assert ok["status"] == "SUCCEEDED", f"encoding 10,000 characters ended {ok!r}"
    want = base64.b64encode(plain.encode()).decode()
    assert json.loads(ok["output"]) == {"value": want}, (
        f"10,000-character encode produced {ok['output'][:120]!r}..., not the standard encoding"
    )

    over = _run(sfn, arn, "encode", plain + "k")
    got = (over["status"], over.get("error"))
    assert got == ("FAILED", "States.Runtime"), f"encoding 10,001 characters ended {got!r}, expected a States.Runtime failure"
    # The cause is free text; it is held only to naming the intrinsic that refused the input.
    assert "States.Base64Encode($.text)" in over.get("cause", ""), (
        f"encoding 10,001 characters: the failure cause does not name States.Base64Encode: {over.get('cause')!r}"
    )

    encoded = base64.b64encode(b"\x5a" * 7500).decode()  # 10,000 characters of base64
    assert len(encoded) == 10000, f"test input is {len(encoded)} characters"
    ok = _run(sfn, arn, "decode", encoded)
    assert ok["status"] == "SUCCEEDED", f"decoding 10,000 characters ended {ok!r}"
    assert json.loads(ok["output"]) == {"value": "Z" * 7500}, (
        f"10,000-character decode produced {ok['output'][:120]!r}..."
    )

    longer = base64.b64encode(b"\x5a" * 7503).decode()  # 10,004 characters, still valid base64
    over = _run(sfn, arn, "decode", longer)
    got = (over["status"], over.get("error"))
    assert got == ("FAILED", "States.Runtime"), f"decoding 10,004 characters ended {got!r}, expected a States.Runtime failure"
    # The cause is free text; it is held only to naming the intrinsic that refused the input.
    assert "States.Base64Decode($.text)" in over.get("cause", ""), (
        f"decoding 10,004 characters: the failure cause does not name States.Base64Decode: {over.get('cause')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
