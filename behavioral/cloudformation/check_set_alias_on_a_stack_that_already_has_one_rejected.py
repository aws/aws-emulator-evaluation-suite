"""set-alias-on-a-stack-that-already-has-one-rejected."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "set-alias-on-a-stack-that-already-has-one-rejected"
GROUP = "stack-alias"
SERVICES = ["cloudformation"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_TEMPLATE = json.dumps({"Resources": {"Marker": {"Type": "AWS::CloudFormation::WaitConditionHandle"}}})
_DONE = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
         "DELETE_COMPLETE", "DELETE_FAILED"}


def _until(ctx, cap: float):
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return time.monotonic() + max(5.0, min(cap, left - 60.0))


def _created(ctx, cfn, stack_id: str) -> str:
    """The stack's status once creation has finished."""
    stop = _until(ctx, 600.0)
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _DONE:
            return status
        if time.monotonic() > stop:
            raise AssertionError(f"stack creation still {status!r} at the deadline")
        time.sleep(2)


def _delete(ctx, cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    stop = _until(ctx, 300.0)
    while cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"] != "DELETE_COMPLETE":
        if time.monotonic() > stop:
            raise AssertionError("the stack did not reach DELETE_COMPLETE in its cleanup budget")
        time.sleep(2)


def _unset(cfn, alias: str) -> None:
    """RemoveAlias for ``alias`` while it still names a stack."""
    try:
        cfn.describe_stacks(StackName=alias)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return
        raise
    cfn.remove_alias(AliasName=alias)


def _error_of(call) -> tuple:
    """``(code, message)`` raised by ``call()``; an accepted call raises AssertionError."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call answered {got!r}")


def _owner(ctx, cfn, alias: str) -> str:
    """The StackId ``alias`` resolves to, polled while the alias is still propagating."""
    stop = _until(ctx, 60.0)
    while True:
        try:
            return cfn.describe_stacks(StackName=alias)["Stacks"][0]["StackId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationError" or time.monotonic() > stop:
                raise
        time.sleep(2)


def _unresolved(ctx, cfn, alias: str) -> tuple:
    """DescribeStacks' refusal for ``alias``, polled until the alias names no stack."""
    stop = _until(ctx, 60.0)
    while True:
        try:
            cfn.describe_stacks(StackName=alias)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > stop:
            raise AssertionError(f"alias {alias!r} still names a stack")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack holds at most one alias: SetAlias with a second alias is refused with
    LimitExceededException, the first alias still resolves, and once it is removed the second is accepted.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_SetAlias.html"""
    cfn = ctx.client("cloudformation")
    name = ctx.unique_name("sim2real-cfn-onealias-")
    first = ctx.unique_name("sim2realFirstAlias-")
    second = ctx.unique_name("sim2realSecondAlias-")

    stack_id = cfn.create_stack(StackName=name, TemplateBody=_TEMPLATE, Tags=_LABEL)["StackId"]
    ctx.on_cleanup(lambda: _delete(ctx, cfn, stack_id))
    assert re.fullmatch(
        rf"arn:aws:cloudformation:{re.escape(ctx.region)}:{ctx.account}:stack/{re.escape(name)}/[0-9a-f-]{{36}}",
        stack_id), "CreateStack's StackId is not this stack's ARN in this account and Region"
    status = _created(ctx, cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"the stack ended {status!r}"

    cfn.set_alias(StackName=name, AliasName=first)
    ctx.on_cleanup(lambda: _unset(cfn, first))
    owner = _owner(ctx, cfn, first)
    assert owner == stack_id, f"the first alias resolved to another stack: match {owner == stack_id!r}"

    # Registered before the call that should be refused, in case it is accepted.
    ctx.on_cleanup(lambda: _unset(cfn, second))
    code, message = _error_of(lambda: cfn.set_alias(StackName=name, AliasName=second))
    want = (f"Only one active alias allowed per stack. Stack {name} already has an active alias "
            f"{first}.")
    assert (code, message) == ("LimitExceededException", want), (
        f"a second SetAlias on the stack answered {code!r} {message!r}")
    gone = _unresolved(ctx, cfn, second)
    assert gone == ("ValidationError", f"Stack with id {second} does not exist"), (
        f"the refused alias resolves or answers otherwise: {gone!r}")
    kept = cfn.describe_stacks(StackName=name)["Stacks"][0].get("AliasName")
    assert kept == first, f"after the refusal the stack reads alias {kept!r}, expected {first!r}"

    cfn.remove_alias(AliasName=first)
    _unresolved(ctx, cfn, first)
    cfn.set_alias(StackName=name, AliasName=second)
    owner = _owner(ctx, cfn, second)
    assert owner == stack_id, f"the second alias resolved to another stack: match {owner == stack_id!r}"
    now = cfn.describe_stacks(StackName=name)["Stacks"][0].get("AliasName")
    assert now == second, f"after the swap the stack reads alias {now!r}, expected {second!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
