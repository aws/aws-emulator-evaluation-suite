"""execute-change-set-token-reused-on-another-change-set-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-change-set-token-reused-on-another-change-set-rejected"
GROUP = "change-sets"
SERVICES = ["cloudformation"]

# Terminal statuses of each stack operation; a poll exits only on those of the operation it awaits.
_CREATE_ENDS = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED"}
_UPDATE_ENDS = {"UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED"}


def _handles(count: int) -> str:
    """A template of ``count`` wait-condition handles, which provision nothing outside the stack."""
    resources = {f"Marker{i}": {"Type": "AWS::CloudFormation::WaitConditionHandle"} for i in range(count)}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources})


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _change_set_ready(cfn, stack, change_set, budget_s=180):
    """Poll the change set until it settles; return the description."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = cfn.describe_change_set(StackName=stack, ChangeSetName=change_set)
        if desc["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"change set {change_set} still {desc['Status']!r} after {budget_s}s")
        time.sleep(2)


def _stack_settled(cfn, stack, ends, budget_s=300):
    """Poll the stack until it reaches one of ``ends``, the started operation's terminal statuses."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        if status in ends:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s}s")
        time.sleep(2)


def _logical_ids(cfn, stack):
    pages = cfn.get_paginator("list_stack_resources").paginate(StackName=stack)
    return sorted(r["LogicalResourceId"] for page in pages for r in page["StackResourceSummaries"])


def _delete_stack(cfn, stack):
    """Delete the stack and wait until it is gone; DeleteStack of an absent stack succeeds."""
    cfn.delete_stack(StackName=stack)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A ClientRequestToken that executed one change set is refused with TokenAlreadyExistsException
    for another change set of the same stack, which stays AVAILABLE and unapplied until a new token.
    """
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-behav-cstoken-")
    token = ctx.unique_name("tok")
    fresh_token = ctx.unique_name("tok")
    tags_ = [{"Key": "sim2real", "Value": CHECK}]

    ctx.on_cleanup(lambda: _delete_stack(cfn, stack))
    cfn.create_change_set(
        StackName=stack, ChangeSetName="initial", ChangeSetType="CREATE",
        TemplateBody=_handles(1), Tags=tags_,
    )
    initial = _change_set_ready(cfn, stack, "initial")
    assert initial["Status"] == "CREATE_COMPLETE", f"initial change set settled as {initial['Status']!r}"

    # Positive control: the token executes its own change set, and an identical retry is accepted.
    cfn.execute_change_set(StackName=stack, ChangeSetName="initial", ClientRequestToken=token)
    created = _stack_settled(cfn, stack, _CREATE_ENDS)
    assert created == "CREATE_COMPLETE", f"stack after the first execute is {created!r}"
    cfn.execute_change_set(StackName=stack, ChangeSetName="initial", ClientRequestToken=token)
    assert _logical_ids(cfn, stack) == ["Marker0"], (
        f"stack resources after the retried execute: {_logical_ids(cfn, stack)!r}"
    )

    cfn.create_change_set(
        StackName=stack, ChangeSetName="second", ChangeSetType="UPDATE", TemplateBody=_handles(2),
    )
    second = _change_set_ready(cfn, stack, "second")
    assert second["Status"] == "CREATE_COMPLETE", f"second change set settled as {second['Status']!r}"

    got = _refusal(lambda: cfn.execute_change_set(
        StackName=stack, ChangeSetName="second", ClientRequestToken=token,
    ))
    expected = (
        "TokenAlreadyExistsException",
        f"The client request token {token} has already been used for this stack. "
        "Retry the request with a different client request token",
    )
    assert got == expected, f"reused token on another change set: expected {expected!r}, got {got!r}"

    # Effect absent: the refused change set is still executable and the stack was not updated.
    after = cfn.describe_change_set(StackName=stack, ChangeSetName="second")
    assert after["ExecutionStatus"] == "AVAILABLE", (
        f"refused change set ExecutionStatus is {after['ExecutionStatus']!r}, expected 'AVAILABLE'"
    )
    status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
    assert status == "CREATE_COMPLETE", f"stack status after the refusal is {status!r}"
    assert _logical_ids(cfn, stack) == ["Marker0"], (
        f"stack resources after the refusal: {_logical_ids(cfn, stack)!r}, expected only Marker0"
    )

    # Restore: the same change set executes under a token not used before.
    cfn.execute_change_set(StackName=stack, ChangeSetName="second", ClientRequestToken=fresh_token)
    updated = _stack_settled(cfn, stack, _UPDATE_ENDS)
    assert updated == "UPDATE_COMPLETE", f"stack after executing with a fresh token is {updated!r}"
    assert _logical_ids(cfn, stack) == ["Marker0", "Marker1"], (
        f"stack resources after the update: {_logical_ids(cfn, stack)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
