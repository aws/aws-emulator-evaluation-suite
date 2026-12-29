"""item-reader-max-items-over-100000000-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "item-reader-max-items-over-100000000-rejected"
GROUP = "distributed_map"
SERVICES = ["stepfunctions"]

_CEILING = 100_000_000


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _make_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-readcap-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    scope = f"arn:aws:states:{ctx.region}:{ctx.account}"
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "states:StartExecution",
         "Resource": f"{scope}:stateMachine:sim2real-sfn-readcap-*"},
        {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
         "Resource": f"{scope}:execution:sim2real-sfn-readcap-*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="children", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="children"), "NoSuchEntity"))
    return arn


def _gone(sfn, arn: str) -> None:
    """Delete the state machine and wait until it no longer describes, so its role outlives it."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return
        raise
    # a deleted state machine stays DELETING for a while; its role is removed only after it is gone
    deadline = time.monotonic() + 250.0
    while time.monotonic() < deadline:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(5)  # poll-interval: a delete that takes minutes, read every few seconds
    raise AssertionError("state machine still described 250 s after its delete")


def _definition(max_items: int) -> str:
    return json.dumps({
        "StartAt": "Fan",
        "States": {"Fan": {
            "Type": "Map",
            "ItemReader": {
                "Resource": "arn:aws:states:::s3:getObject",
                "ReaderConfig": {"InputType": "JSON", "MaxItems": max_items},
                "Parameters": {"Bucket.$": "$.bucket", "Key": "items.json"},
            },
            "ItemProcessor": {
                "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "STANDARD"},
                "StartAt": "Echo",
                "States": {"Echo": {"Type": "Pass", "End": True}},
            },
            "End": True,
        }},
    })


def _create(ctx, sfn, name: str, role_arn: str, max_items: int):
    """CreateStateMachine, retried only while the new role cannot yet be assumed."""
    for attempt in range(8):
        try:
            return sfn.create_state_machine(
                name=name, definition=_definition(max_items), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Distributed Map whose ItemReader ReaderConfig MaxItems is one over 100,000,000 is refused as
    an invalid definition and creates nothing, while exactly 100,000,000 is accepted.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/input-output-itemreader.html
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _make_role(ctx)
    scope = f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine"

    at_limit = ctx.unique_name("sim2real-sfn-readcap-")
    created = _create(ctx, sfn, at_limit, role_arn, _CEILING)["stateMachineArn"]
    ctx.on_cleanup(lambda a=created: _gone(sfn, a))
    assert created == f"{scope}:{at_limit}", "the accepted state machine's ARN is not stateMachine:<name>"
    stored = json.loads(sfn.describe_state_machine(stateMachineArn=created)["definition"])
    kept = stored["States"]["Fan"]["ItemReader"]["ReaderConfig"]["MaxItems"]
    assert kept == _CEILING, f"the accepted definition stored MaxItems {kept!r}"

    over = ctx.unique_name("sim2real-sfn-readcap-")
    ctx.on_cleanup(lambda a=f"{scope}:{over}": _gone(sfn, a))
    got = _refusal(lambda: _create(ctx, sfn, over, role_arn, _CEILING + 1))
    assert got == ("InvalidDefinition", (
        "Invalid State Machine Definition: 'SCHEMA_VALIDATION_FAILED: Maximum value is "
        f"{_CEILING} at /States/Fan/ItemReader/ReaderConfig/MaxItems'")), f"MaxItems one over 100,000,000 answered {got!r}"

    missing = _refusal(lambda: sfn.describe_state_machine(stateMachineArn=f"{scope}:{over}"))
    assert missing == ("StateMachineDoesNotExist", f"State Machine Does Not Exist: '{scope}:{over}'"), (
        f"the refused definition's name described as {missing!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
