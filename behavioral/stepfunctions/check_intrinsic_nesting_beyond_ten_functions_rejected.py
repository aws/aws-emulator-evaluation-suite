"""intrinsic-nesting-beyond-ten-functions-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-nesting-beyond-ten-functions-rejected"
GROUP = "intrinsic-functions"
SERVICES = ["stepfunctions"]

_STATES_TRUST = json.dumps(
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


def _time_left(ctx) -> float:
    """Seconds the runner leaves this check, or 300 s outside a runner's budget."""
    left = ctx.time_left()
    return 300.0 if left is None else left


def _chain(depth: int) -> str:
    """``depth`` States.MathAdd calls, each wrapping the last and adding one to $.n."""
    expr = "$.n"
    for _ in range(depth):
        expr = f"States.MathAdd({expr}, 1)"
    return expr


def _flow(depth: int) -> str:
    return json.dumps(
        {
            "StartAt": "Climb",
            "States": {
                "Climb": {"Type": "Pass", "Parameters": {"n.$": _chain(depth)}, "End": True}
            },
        }
    )


def _skip_not_found(undo, *codes: str):
    """Cleanup wrapper: the given not-found codes mean done, any other error propagates."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _delete_and_wait(sfn, arn: str, ctx) -> None:
    """Delete the machine, then poll until it is deleting or gone so its role is removed after."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    limit = time.monotonic() + max(10.0, min(60.0, _time_left(ctx) - 5))
    while True:
        try:
            state = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if state == "DELETING":
            return
        if time.monotonic() > limit:
            raise AssertionError(f"machine still {state!r} after its delete: {arn}")
        time.sleep(2)


def _create(ctx, sfn, name: str, depth: int, role_arn: str) -> str:
    """CreateStateMachine for a ``depth``-deep chain; a machine it makes is cleaned up."""
    arn = sfn.create_state_machine(
        name=name,
        definition=_flow(depth),
        roleArn=role_arn,
        type="EXPRESS",
        tags=[{"key": "sim2real", "value": CHECK}],
    )["stateMachineArn"]
    ctx.on_cleanup(lambda a=arn: _delete_and_wait(sfn, a, ctx))
    return arn


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "plane:control",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """A field may nest up to 10 intrinsic functions: a 10-deep chain is accepted and evaluates in
    full, and an 11-deep chain is refused at CreateStateMachine with no machine created.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-sfn-nest-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=_STATES_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_skip_not_found(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))

    ten_name = ctx.unique_name("sim2real-nest10-")
    ten_arn = None
    for attempt in range(10):
        try:
            ten_arn = _create(ctx, sfn, ten_name, 10, role_arn)
            break
        except ClientError as exc:
            # A freshly made role is refused until IAM propagates its trust policy.
            if (
                exc.response["Error"]["Code"] != "AccessDeniedException"
                or attempt == 9
                or _time_left(ctx) < 60
            ):
                raise
            time.sleep(min(2 ** attempt, 10))

    ran = sfn.start_sync_execution(stateMachineArn=ten_arn, input=json.dumps({"n": 32}))
    assert ran["status"] == "SUCCEEDED", f"the 10-deep chain ended {ran['status']!r}: {ran!r}"
    assert json.loads(ran["output"]) == {"n": 42}, (
        f"ten nested additions of 1 to 32 gave {ran['output']!r}, expected {{'n': 42}}"
    )

    eleven_name = ctx.unique_name("sim2real-nest11-")
    try:
        made = _create(ctx, sfn, eleven_name, 11, role_arn)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"an 11-deep intrinsic chain was accepted as {made!r}")
    want = (
        "InvalidDefinition",
        "Invalid State Machine Definition: 'SCHEMA_VALIDATION_FAILED: The value for the field "
        "'n.$' must be a valid JSONPath or a valid intrinsic function call at /States/Climb/Parameters'",
    )
    assert got == want, f"the 11-deep chain was refused with {got!r}, expected {want!r}"

    would_be = ten_arn[: -len(ten_name)] + eleven_name
    try:
        found = sfn.describe_state_machine(stateMachineArn=would_be)
    except ClientError as exc:
        absent = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"the refused machine exists: {found.get('status')!r}")
    assert absent[0] == "StateMachineDoesNotExist", (
        f"reading the refused machine answered code {absent[0]!r}"
    )
    assert eleven_name in absent[1], "the not-found answer does not name the refused machine"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
