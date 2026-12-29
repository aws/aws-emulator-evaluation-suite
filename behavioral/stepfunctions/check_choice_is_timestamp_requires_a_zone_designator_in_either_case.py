"""choice-is-timestamp-requires-a-zone-designator-in-either-case."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "choice-is-timestamp-requires-a-zone-designator-in-either-case"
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

# The classifier routes the value at $.probe: Timestamp first, then plain String, else Other.
_DEFINITION = {
    "StartAt": "Classify",
    "States": {
        "Classify": {
            "Type": "Choice",
            "Choices": [
                {"Variable": "$.probe", "IsTimestamp": True, "Next": "AsTimestamp"},
                {"Variable": "$.probe", "IsString": True, "Next": "AsString"},
            ],
            "Default": "AsOther",
        },
        "AsTimestamp": {"Type": "Pass", "Result": {"kind": "timestamp"}, "End": True},
        "AsString": {"Type": "Pass", "Result": {"kind": "string"}, "End": True},
        "AsOther": {"Type": "Pass", "Result": {"kind": "other"}, "End": True},
    },
}

# (value, expected kind, why)
_CASES = [
    ("2016-08-18T17:33:00Z", "timestamp", "the documented form: uppercase T and uppercase Z"),
    ("2016-08-18T17:33:00+05:30", "timestamp", "a numeric offset stands in for Z"),
    ("2016-08-18t17:33:00Z", "timestamp", "a lowercase t separator is still read as a timestamp"),
    ("2016-08-18T17:33:00z", "timestamp", "a lowercase z designator is still read as a timestamp"),
    ("2016-08-18t17:33:00z", "timestamp", "both letters lowercase are still read as a timestamp"),
    ("2016-08-18T17:33:00.250Z", "timestamp", "fractional seconds are part of the RFC3339 form"),
    ("2016-08-18T17:33:00", "string", "a value with neither Z nor an offset is not a timestamp"),
    ("2016-08-18 17:33:00Z", "string", "a space in place of the T separator is not a timestamp"),
    ("2016-08-18", "string", "a bare date is not a timestamp"),
]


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
    """Delete the machine and wait until it is gone, so its role outlives it."""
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


def _create_machine(ctx, sfn, name: str, role_arn: str) -> str:
    """CreateStateMachine, retried while the new role is not yet assumable by Step Functions."""
    left = ctx.time_left()
    deadline = time.monotonic() + (90.0 if left is None else max(5.0, min(90.0, left - 60)))
    attempt = 0
    while True:
        attempt += 1
        try:
            return sfn.create_state_machine(
                name=name,
                definition=json.dumps(_DEFINITION),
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
    """IsTimestamp holds for an RFC3339 date-time with a T separator and a Z or numeric offset, read
    in either letter case; a missing zone, a space separator or a bare date stay plain strings.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/state-choice.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role_name = ctx.unique_name("sim2real-tsgram-role-")
    machine_name = ctx.unique_name("sim2real-tsgram-")

    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    arn = _create_machine(ctx, sfn, machine_name, role_arn)
    ctx.on_cleanup(lambda: _delete_machine(sfn, arn))

    observed = {}
    for value, _, _ in _CASES:
        resp = sfn.start_sync_execution(stateMachineArn=arn, input=json.dumps({"probe": value}))
        assert resp["status"] == "SUCCEEDED", (
            f"classifying {value!r} ended {resp['status']!r}: "
            f"{resp.get('error')!r} {resp.get('cause')!r}"
        )
        observed[value] = json.loads(resp["output"])["kind"]

    wrong = {
        value: (observed[value], want, why)
        for value, want, why in _CASES
        if observed[value] != want
    }
    assert not wrong, f"IsTimestamp classified values against the RFC3339 profile: {wrong!r}"

    # A non-string never reaches IsTimestamp's string grammar: a number falls through both rules.
    numeric = sfn.start_sync_execution(stateMachineArn=arn, input=json.dumps({"probe": 20160818}))
    assert numeric["status"] == "SUCCEEDED", f"numeric probe ended {numeric['status']!r}"
    assert json.loads(numeric["output"]) == {"kind": "other"}, (
        f"a number must satisfy neither IsTimestamp nor IsString; got {numeric['output']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
