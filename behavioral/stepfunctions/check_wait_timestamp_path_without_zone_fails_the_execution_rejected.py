"""wait-timestamp-path-without-zone-fails-the-execution-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "wait-timestamp-path-without-zone-fails-the-execution-rejected"
GROUP = "wait-grammar"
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

# A Wait on an instant already past proceeds at once, so every case below ends without waiting.
_DEFINITION = json.dumps({
    "StartAt": "Hold",
    "States": {
        "Hold": {"Type": "Wait", "TimestampPath": "$.until", "Next": "Release"},
        "Release": {"Type": "Pass", "Result": "released", "End": True},
    },
})

_PROCEEDS = [
    "2001-02-03T04:05:06Z",
    "2001-02-03T04:05:06+01:00",
    "2001-02-03t04:05:06z",
]
_UNZONED = "2001-02-03T04:05:06"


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
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A Wait state's TimestampPath accepts a past instant with Z, an offset or lowercase letters and
    proceeds, but a value with no zone fails the execution with States.Runtime before Release runs.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/state-wait.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role_name = ctx.unique_name("sim2real-waitts-role-")
    name = ctx.unique_name("sim2real-waitts-")

    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    arn = _create(ctx, sfn, name, _DEFINITION, role_arn)
    ctx.on_cleanup(lambda: _delete_machine(sfn, arn))

    proceeded = {}
    for value in _PROCEEDS:
        resp = sfn.start_sync_execution(stateMachineArn=arn, input=json.dumps({"until": value}))
        proceeded[value] = (resp["status"], resp.get("output"), resp.get("error"))
    wrong = {v: got for v, got in proceeded.items() if got != ("SUCCEEDED", '"released"', None)}
    assert not wrong, f"a past zoned instant must let the Wait proceed to Release: {wrong!r}"

    failed = sfn.start_sync_execution(stateMachineArn=arn, input=json.dumps({"until": _UNZONED}))
    outcome = (failed["status"], failed.get("error"), failed.get("output"))
    assert outcome == ("FAILED", "States.Runtime", None), (
        f"an unzoned TimestampPath value must fail the execution with no output; got {outcome!r}"
    )
    expected = (
        "An error occurred while executing the state 'Hold' (entered at the event id #2). "
        "The TimestampPath parameter does not reference a valid ISO-8601 extended offset "
        f"date-time format string: $.until == {_UNZONED}"
    )
    assert failed.get("cause") == expected, (
        f"failure cause {failed.get('cause')!r}, expected {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
