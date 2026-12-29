"""choice-timestamp-literal-without-zone-rejected-at-create."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "choice-timestamp-literal-without-zone-rejected-at-create"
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

_ZONED = "2030-06-01T09:30:00Z"
_UNZONED = "2030-06-01T09:30:00"


_OPERATORS = (
    "TimestampEquals",
    "TimestampGreaterThan",
    "TimestampGreaterThanEquals",
    "TimestampLessThan",
    "TimestampLessThanEquals",
)


def _definition(cutoffs: dict[str, str]) -> str:
    """One Choice state per operator, chained; each records under its own name whether $.at
    satisfies that operator against its literal cutoff."""
    states: dict[str, dict] = {}
    for i, op in enumerate(_OPERATORS):
        after = {"End": True} if i == len(_OPERATORS) - 1 else {"Next": _OPERATORS[i + 1]}
        states[op] = {
            "Type": "Choice",
            "Choices": [{"Variable": "$.at", op: cutoffs[op], "Next": f"{op}Yes"}],
            "Default": f"{op}No",
        }
        for suffix, verdict in (("Yes", True), ("No", False)):
            states[f"{op}{suffix}"] = {
                "Type": "Pass", "Result": verdict, "ResultPath": f"$.{op}", **after,
            }
    return json.dumps({"StartAt": _OPERATORS[0], "States": states})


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """CreateStateMachine refuses with InvalidDefinition, creating nothing, a Choice rule whose
    timestamp literal has no Z or offset under each of the five Timestamp operators; the same
    chain with Z literals deploys and each operator routes by instant either side of its cutoff.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/state-choice.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role_name = ctx.unique_name("sim2real-tslit-role-")
    good_name = ctx.unique_name("sim2real-tslit-ok-")

    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    # Positive control: every operator with a zoned literal deploys, proving the role usable.
    zoned = {op: _ZONED for op in _OPERATORS}
    good_arn = _create(ctx, sfn, good_name, _definition(zoned), role_arn)
    ctx.on_cleanup(lambda: _delete_machine(sfn, good_arn))
    assert re.fullmatch(
        rf"arn:[^:]+:states:{re.escape(ctx.region)}:{ctx.account}:stateMachine:"
        rf"{re.escape(good_name)}",
        good_arn,
    ), f"CreateStateMachine returned an ARN of unexpected shape for {good_name!r}"
    prefix = good_arn.rsplit(":", 1)[0] + ":"

    for op in _OPERATORS:
        bad_name = ctx.unique_name("sim2real-tslit-bad-")
        bad_arn = prefix + bad_name
        ctx.on_cleanup(lambda arn=bad_arn: _delete_machine(sfn, arn))
        one_unzoned = {**zoned, op: _UNZONED}
        got = _refusal(
            lambda name=bad_name, definition=_definition(one_unzoned): sfn.create_state_machine(
                name=name,
                definition=definition,
                roleArn=role_arn,
                type="EXPRESS",
                tags=[{"key": "sim2real", "value": CHECK}],
            )
        )
        expected = (
            "InvalidDefinition",
            "Invalid State Machine Definition: 'SCHEMA_VALIDATION_FAILED: String does not match "
            f"RFC3339 timestamp at /States/{op}/Choices[0]/{op}'",
        )
        assert got == expected, (
            f"an unzoned {op} literal was refused with {got!r}, expected {expected!r}"
        )

        gone_code, _ = _refusal(
            lambda arn=bad_arn: sfn.describe_state_machine(stateMachineArn=arn)
        )
        assert gone_code == "StateMachineDoesNotExist", (
            f"the refused {op} definition must leave no machine behind; "
            f"describe answered {gone_code!r}"
        )

    # Each operator of the zoned chain, one second before, at and one second after the cutoff.
    cases = {
        "2030-06-01T09:29:59Z": (False, False, False, True, True),
        _ZONED: (True, False, True, False, True),
        "2030-06-01T09:30:01Z": (False, True, True, False, False),
    }
    for at, verdicts in cases.items():
        result = sfn.start_sync_execution(stateMachineArn=good_arn, input=json.dumps({"at": at}))
        assert result["status"] == "SUCCEEDED", (
            f"the zoned chain must succeed for {at}; got {result['status']!r}"
        )
        expected_out = {"at": at, **dict(zip(_OPERATORS, verdicts))}
        out = json.loads(result["output"])
        assert out == expected_out, f"operators routed {out!r} for {at}, expected {expected_out!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
