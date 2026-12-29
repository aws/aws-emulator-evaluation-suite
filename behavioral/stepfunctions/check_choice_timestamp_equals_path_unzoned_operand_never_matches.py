"""choice-timestamp-equals-path-unzoned-operand-never-matches."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "choice-timestamp-equals-path-unzoned-operand-never-matches"
GROUP = "choice-grammar"
SERVICES = ["stepfunctions"]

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

# The rule compares $.left with the timestamp found at $.right.
_DEFINITION = json.dumps({
    "StartAt": "Compare",
    "States": {
        "Compare": {
            "Type": "Choice",
            "Choices": [
                {"Variable": "$.left", "TimestampEqualsPath": "$.right", "Next": "Same"},
            ],
            "Default": "Different",
        },
        "Same": {"Type": "Pass", "Result": "same", "End": True},
        "Different": {"Type": "Pass", "Result": "different", "End": True},
    },
})

_LEFT = "2022-11-05T18:00:00Z"
_UNZONED = "2022-11-05T18:00:00"

def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_machine(sfn, arn: str) -> None:
    """Delete the machine if it exists and wait until it is gone, so its role outlives it."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + 270.0
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("state machine still present 270 s after its delete")
        time.sleep(2.0)


def _create(ctx, sfn, name: str, definition: str, role_arn: str) -> str:
    """CreateStateMachine, retried while the new role is not yet assumable by Step Functions."""
    left = ctx.time_left()
    deadline = time.monotonic() + (90.0 if left is None else max(5.0, min(90.0, left - 60)))
    attempt = 0
    while True:
        attempt += 1
        try:
            return sfn.create_state_machine(
                name=name,
                definition=definition,
                roleArn=role_arn,
                type="EXPRESS",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            if attempt >= 10 or time.monotonic() > deadline:
                raise
            time.sleep(min(2.0 * attempt, 10.0))


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """TimestampEqualsPath matches one instant written at two offsets and not a later one; an operand
    with no zone is no timestamp, so it never matches, even against a byte-identical string.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/state-choice.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role_name = ctx.unique_name("sim2real-tseqp-role-")
    name = ctx.unique_name("sim2real-tseqp-")

    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    arn = _create(ctx, sfn, name, _DEFINITION, role_arn)
    ctx.on_cleanup(lambda: _delete_machine(sfn, arn))

    def compare(right: str, left: str = _LEFT) -> dict:
        return sfn.start_sync_execution(
            stateMachineArn=arn, input=json.dumps({"left": left, "right": right})
        )

    same = compare("2022-11-05T20:00:00+02:00")
    later = compare("2022-11-05T18:00:01Z")
    routed = (same["status"], same.get("output"), later["status"], later.get("output"))
    assert routed == ("SUCCEEDED", '"same"', "SUCCEEDED", '"different"'), (
        f"one instant at +02:00 must equal its Z form and one second later must not; got {routed!r}"
    )

    # An unzoned value is read as no timestamp at all: the rule falls through rather than failing.
    for left in (_LEFT, _UNZONED):
        resp = compare(_UNZONED, left)
        got = (resp["status"], resp.get("output"), resp.get("error"))
        assert got == ("SUCCEEDED", '"different"', None), (
            f"left={left!r} against an unzoned right operand must fall to Default; got {got!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
