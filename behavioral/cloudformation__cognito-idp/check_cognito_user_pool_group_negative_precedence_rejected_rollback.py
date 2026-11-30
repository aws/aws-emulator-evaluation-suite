"""cognito-user-pool-group-negative-precedence-rejected-rollback."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cognito-user-pool-group-negative-precedence-rejected-rollback"
GROUP = "deploy_functional"
SERVICES = ["cloudformation", "cognito-idp"]

_DONE_STATUSES = {
    "CREATE_COMPLETE", "CREATE_FAILED", "DELETE_COMPLETE", "DELETE_FAILED",
    "ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "UPDATE_COMPLETE", "UPDATE_FAILED",
    "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
}


def _wait_for_terminal_status(cfn, stack_name: str, timeout_s: float = 180.0) -> str:
    deadline = time.monotonic() + timeout_s
    status = None
    while time.monotonic() < deadline:
        status = cfn.describe_stacks(StackName=stack_name)["Stacks"][0]["StackStatus"]
        if status in _DONE_STATUSES:
            return status
        time.sleep(3)
    raise AssertionError(f"{stack_name} did not reach a terminal status within {timeout_s}s (last={status!r})")


def _template(pool_id: str, precedence: int) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Group": {
                "Type": "AWS::Cognito::UserPoolGroup",
                "Properties": {"UserPoolId": pool_id, "Precedence": precedence},
            },
        },
        "Outputs": {"GroupRef": {"Value": {"Ref": "Group"}}},
    })


def _stack_status(cfn, stack_name: str):
    """The stack's status, or None once DescribeStacks answers AWS's exact not-exist refusal."""
    try:
        return cfn.describe_stacks(StackName=stack_name)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        err = exc.response.get("Error", {})
        if err.get("Code") == "ValidationError" and err.get("Message") == (
            f"Stack with id {stack_name} does not exist"
        ):
            return None
        raise


def _remove_stack(cfn, stack_name: str, timeout_s: float = 300.0) -> None:
    """Delete the stack and wait until it is gone; raise on DELETE_FAILED or a timeout."""
    if _stack_status(cfn, stack_name) is None:
        return
    cfn.delete_stack(StackName=stack_name)
    deadline = time.monotonic() + timeout_s
    status = None
    while time.monotonic() < deadline:
        status = _stack_status(cfn, stack_name)
        if status is None or status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED":
            raise AssertionError(f"stack {stack_name} ended DELETE_FAILED")
        time.sleep(3)
    raise AssertionError(f"stack {stack_name} not deleted within {timeout_s}s (last={status!r})")


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A UserPoolGroup declaring a negative Precedence fails schema validation before any
    provisioning and rolls back; the same template with Precedence at its floor of 0 succeeds.
    """
    cfn = ctx.client("cloudformation")
    cognito = ctx.client("cognito-idp")

    pool_id = cognito.create_user_pool(
        PoolName=ctx.unique_name("sim2real-cfnprec-pool-")
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda: cognito.delete_user_pool(UserPoolId=pool_id))

    bad_stack = ctx.unique_name("sim2real-cfnprec-bad-")
    ctx.on_cleanup(lambda: _remove_stack(cfn, bad_stack))

    cfn.create_stack(StackName=bad_stack, TemplateBody=_template(pool_id, -1))
    status = _wait_for_terminal_status(cfn, bad_stack)
    assert status == "ROLLBACK_COMPLETE", (
        f"stack status after declaring Precedence=-1 is {status!r}, expected ROLLBACK_COMPLETE"
    )

    validation_events = [
        e for e in cfn.describe_events(StackName=bad_stack)["OperationEvents"]
        if e.get("EventType") == "VALIDATION_ERROR" and e.get("LogicalResourceId") == "Group"
    ]
    assert len(validation_events) == 1, (
        f"expected exactly one VALIDATION_ERROR event for Group, got {len(validation_events)}"
    )
    event = validation_events[0]
    assert event["ValidationName"] == "PROPERTY_VALIDATION", (
        f"ValidationName was {event['ValidationName']!r}, expected 'PROPERTY_VALIDATION'"
    )
    expected_reason = "#/Precedence: -1 is not greater or equal to 0"
    assert event["ValidationStatusReason"] == expected_reason, (
        f"ValidationStatusReason was {event['ValidationStatusReason']!r}, expected {expected_reason!r}"
    )
    assert event["PhysicalResourceId"] == "", (
        f"rejected resource must never have provisioned, but PhysicalResourceId is {event['PhysicalResourceId']!r}"
    )

    resources = cfn.list_stack_resources(StackName=bad_stack)["StackResourceSummaries"]
    assert resources == [], f"expected no stack resources provisioned, got {resources!r}"
    groups = cognito.list_groups(UserPoolId=pool_id)["Groups"]
    assert groups == [], f"pool groups are {groups!r}, expected none to exist"

    # Positive control: Precedence at its documented floor of 0 is accepted.
    good_stack = ctx.unique_name("sim2real-cfnprec-good-")
    ctx.on_cleanup(lambda: _remove_stack(cfn, good_stack))
    cfn.create_stack(StackName=good_stack, TemplateBody=_template(pool_id, 0))
    status = _wait_for_terminal_status(cfn, good_stack)
    assert status == "CREATE_COMPLETE", (
        f"stack status with Precedence=0 is {status!r}, expected CREATE_COMPLETE"
    )
    outputs = {o["OutputKey"]: o["OutputValue"] for o in cfn.describe_stacks(
        StackName=good_stack
    )["Stacks"][0].get("Outputs", [])}
    created = cognito.get_group(UserPoolId=pool_id, GroupName=outputs["GroupRef"])["Group"]
    assert created["Precedence"] == 0, f"created group precedence is {created['Precedence']!r}, expected 0"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
