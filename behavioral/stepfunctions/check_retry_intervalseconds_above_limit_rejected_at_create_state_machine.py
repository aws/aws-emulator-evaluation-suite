"""retry-intervalseconds-above-limit-rejected-at-create-state-machine."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retry-intervalseconds-above-limit-rejected-at-create-state-machine"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

# IntervalSeconds has a maximum value of 99,999,999.
_CEILING = 99999999


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Map retrier with IntervalSeconds one past 99999999 is refused by CreateStateMachine and
    leaves no state machine, while the ceiling itself is accepted and stored unchanged.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _execution_role(ctx)

    kept_name = ctx.unique_name("sim2real-sfn-ivl-ok-")
    kept_arn = _create_machine(ctx, sfn, kept_name, _definition(_CEILING), role_arn)
    read = sfn.describe_state_machine(stateMachineArn=kept_arn)
    stored = json.loads(read["definition"])["States"]["Each"]["Retry"][0]
    assert (read["status"], stored.get("IntervalSeconds")) == ("ACTIVE", _CEILING), (
        f"IntervalSeconds={_CEILING} must be accepted and read back as written; got "
        f"status={read['status']!r} IntervalSeconds={stored.get('IntervalSeconds')!r}"
    )

    over_name = ctx.unique_name("sim2real-sfn-ivl-over-")
    over_arn = kept_arn[: -len(kept_name)] + over_name
    # Registered first: a target that wrongly accepts the definition still gets it deleted.
    ctx.on_cleanup(_teardown(lambda: _delete_machine(sfn, over_arn), "StateMachineDoesNotExist"))
    refused = _refusal(lambda: sfn.create_state_machine(
        name=over_name, definition=_definition(_CEILING + 1), roleArn=role_arn,
        tags=[{"key": "sim2real", "value": CHECK}]))
    expected = (
        "InvalidDefinition",
        "Invalid State Machine Definition: 'SCHEMA_VALIDATION_FAILED: "
        f"Maximum value is {_CEILING} at /States/Each/Retry[0]/IntervalSeconds'",
    )
    assert refused == expected, (
        f"IntervalSeconds={_CEILING + 1} must be refused as {expected!r}; got {refused!r}"
    )

    absent = _refusal(lambda: sfn.describe_state_machine(stateMachineArn=over_arn))
    assert absent == ("StateMachineDoesNotExist", f"State Machine Does Not Exist: '{over_arn}'"), (
        f"no state machine may exist under the refused name; describe answered {absent!r}"
    )


def _definition(interval: int) -> str:
    """An inline Map whose iteration is a Pass state, carrying one retrier."""
    processor = {"ProcessorConfig": {"Mode": "INLINE"}, "StartAt": "Echo",
                 "States": {"Echo": {"Type": "Pass", "End": True}}}
    retrier = {"ErrorEquals": ["States.ALL"], "IntervalSeconds": interval, "MaxAttempts": 1}
    return json.dumps({"StartAt": "Each", "States": {"Each": {
        "Type": "Map", "ItemsPath": "$.items", "ItemProcessor": processor,
        "Retry": [retrier], "End": True}}})


def _refusal(call):
    """The (code, message) a call is refused with; an accepted call raises."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _teardown(undo, *gone):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return run_undo


def _execution_role(ctx) -> str:
    """A role only Step Functions may assume; it runs nothing."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-ivl-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _delete_machine(sfn, arn: str) -> None:
    """Delete, then wait until describe reports DELETING or not found, so its role outlives it.

    A deleted state machine can stay DELETING for minutes; it never runs again in that status.
    """
    sfn.delete_state_machine(stateMachineArn=arn)
    for _ in range(15):
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(2)
    raise AssertionError("state machine neither DELETING nor gone 30 s after DeleteStateMachine")


def _create_machine(ctx, sfn, name: str, definition: str, role_arn: str) -> str:
    """CreateStateMachine, retried with backoff only while the new role is not yet assumable."""
    pause = 1.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
            continue
        ctx.on_cleanup(lambda a=arn: _delete_machine(sfn, a))
        return arn
    raise AssertionError("CreateStateMachine retries ended without a result")



if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
