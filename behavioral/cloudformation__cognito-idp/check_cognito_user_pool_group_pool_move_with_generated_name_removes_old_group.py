"""cognito-user-pool-group-pool-move-with-generated-name-removes-old-group."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cognito-user-pool-group-pool-move-with-generated-name-removes-old-group"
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


def _stack_output(cfn, stack_name: str, key: str) -> str:
    outputs = cfn.describe_stacks(StackName=stack_name)["Stacks"][0].get("Outputs", [])
    by_key = {o["OutputKey"]: o["OutputValue"] for o in outputs}
    return by_key[key]


def _template(pool_id: str, description: str, precedence: int) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Group": {
                "Type": "AWS::Cognito::UserPoolGroup",
                "Properties": {
                    "UserPoolId": pool_id,
                    "Description": description,
                    "Precedence": precedence,
                },
            },
        },
        "Outputs": {"GroupRef": {"Value": {"Ref": "Group"}}},
    })


def expect_error(fn, code: str, message: str) -> None:
    """Assert ``fn()`` raises exactly ``(code, message)``; raises if it instead succeeds."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        actual = (err.get("Code"), err.get("Message"))
        assert actual == (code, message), f"got {actual!r}, expected {(code, message)!r}"
        return
    raise AssertionError(f"expected ({code!r}, {message!r}) but the call succeeded: {result!r}")


def _stack_status_or_none(cfn, stack_name: str):
    """The stack's status, or None once DescribeStacks reports it does not exist."""
    try:
        return cfn.describe_stacks(StackName=stack_name)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        err = exc.response.get("Error", {})
        if err.get("Code") == "ValidationError" and "does not exist" in err.get("Message", ""):
            return None
        raise


def _remove_stack(cfn, stack_name: str, timeout_s: float = 300.0) -> None:
    """Delete the stack and wait until it is gone, so the pools it references outlive it.

    Raises on DELETE_FAILED or when the stack is still present at the deadline.
    """
    if _stack_status_or_none(cfn, stack_name) is None:
        return
    cfn.delete_stack(StackName=stack_name)
    deadline = time.monotonic() + timeout_s
    status = None
    while time.monotonic() < deadline:
        status = _stack_status_or_none(cfn, stack_name)
        if status is None or status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED":
            raise RuntimeError(f"stack {stack_name} ended in DELETE_FAILED during cleanup")
        time.sleep(3)
    raise RuntimeError(f"stack {stack_name} still {status!r} {timeout_s}s after DeleteStack")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless its code is not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """A UserPoolGroup with no declared GroupName is replaced when only UserPoolId changes: the
    new pool gets a freshly generated name, and the previous generated name in the old pool is gone.
    """
    cfn = ctx.client("cloudformation")
    cognito = ctx.client("cognito-idp")

    source_pool = cognito.create_user_pool(
        PoolName=ctx.unique_name("sim2real-cfngrp-source-")
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: cognito.delete_user_pool(UserPoolId=source_pool),
                             "ResourceNotFoundException"))
    target_pool = cognito.create_user_pool(
        PoolName=ctx.unique_name("sim2real-cfngrp-target-")
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: cognito.delete_user_pool(UserPoolId=target_pool),
                             "ResourceNotFoundException"))

    stack_name = ctx.unique_name("sim2real-cfngrp-stack-")
    ctx.on_cleanup(lambda: _remove_stack(cfn, stack_name))

    cfn.create_stack(StackName=stack_name, TemplateBody=_template(source_pool, "before the move", 0))
    status = _wait_for_terminal_status(cfn, stack_name)
    assert status == "CREATE_COMPLETE", f"stack status after create is {status!r}, expected CREATE_COMPLETE"

    original_ref = _stack_output(cfn, stack_name, "GroupRef")
    assert original_ref, "GroupRef output is empty; CloudFormation did not generate a name"
    original_group = cognito.get_group(UserPoolId=source_pool, GroupName=original_ref)["Group"]
    assert original_group["Description"] == "before the move", (
        f"freshly created group description is {original_group['Description']!r}"
    )

    cfn.update_stack(StackName=stack_name, TemplateBody=_template(target_pool, "after the move", 1))
    status = _wait_for_terminal_status(cfn, stack_name)
    assert status == "UPDATE_COMPLETE", f"stack status after the pool change is {status!r}, expected UPDATE_COMPLETE"

    moved_ref = _stack_output(cfn, stack_name, "GroupRef")
    assert moved_ref, "GroupRef output is empty after the update; CloudFormation did not generate a name"
    assert moved_ref != original_ref, (
        f"the replacement reused the generated name {moved_ref!r} instead of generating a fresh one"
    )

    moved_group = cognito.get_group(UserPoolId=target_pool, GroupName=moved_ref)["Group"]
    assert moved_group["Description"] == "after the move", (
        f"group in the target pool has description {moved_group['Description']!r}, expected 'after the move'"
    )
    assert moved_group["Precedence"] == 1, (
        f"group in the target pool has precedence {moved_group['Precedence']!r}, expected 1"
    )

    expect_error(
        lambda: cognito.get_group(UserPoolId=source_pool, GroupName=original_ref),
        "ResourceNotFoundException", "Group not found.",
    )

    remaining_in_source = cognito.list_groups(UserPoolId=source_pool)["Groups"]
    assert remaining_in_source == [], (
        f"source pool still lists {remaining_in_source!r}; the replaced group must be fully gone"
    )
    remaining_in_target = [g["GroupName"] for g in cognito.list_groups(UserPoolId=target_pool)["Groups"]]
    assert remaining_in_target == [moved_ref], (
        f"target pool lists {remaining_in_target!r}, expected exactly [{moved_ref!r}]"
    )

    cfn.delete_stack(StackName=stack_name)
    deadline = time.monotonic() + 180.0
    while True:
        try:
            cfn.describe_stacks(StackName=stack_name)
        except ClientError as exc:
            err = exc.response.get("Error", {})
            actual = (err.get("Code"), err.get("Message"))
            expected = ("ValidationError", f"Stack with id {stack_name} does not exist")
            assert actual == expected, f"got {actual!r}, expected {expected!r}"
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"{stack_name} still describable 180s after delete_stack")
        time.sleep(3)

    expect_error(
        lambda: cognito.get_group(UserPoolId=target_pool, GroupName=moved_ref),
        "ResourceNotFoundException", "Group not found.",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
