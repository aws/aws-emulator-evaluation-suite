"""stack-alias-naming-another-live-stack-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stack-alias-naming-another-live-stack-rejected"
GROUP = "alias"
SERVICES = ["cloudformation"]

_END_STATES = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "DELETE_COMPLETE",
    "DELETE_FAILED",
})


def _one_handle(label: str) -> str:
    """A template of one wait condition handle whose description carries ``label``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Description": label,
        "Resources": {"Slot": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
    })


def _rejection(call) -> tuple:
    """``(code, message)`` the refused ``call()`` raised; a call that succeeds fails the check."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call should have been refused but returned {result!r}")


def _await_end(cfn, stack_id: str, cap_s: float = 300.0) -> str:
    stop = time.monotonic() + cap_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _END_STATES:
            return status
        if time.monotonic() > stop:
            raise AssertionError(f"stack status still {status!r} after {cap_s:.0f}s")
        time.sleep(2)


def _remove_stack(cfn, stack_id: str) -> None:
    """Delete by StackId after the stack settles; an end other than DELETE_COMPLETE raises."""
    if _await_end(cfn, stack_id) == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack_id)
    last = _await_end(cfn, stack_id)
    if last != "DELETE_COMPLETE":
        raise AssertionError(f"deleting the stack ended {last!r}")


def _launch(ctx, cfn, name: str, label: str) -> str:
    """CreateStack of one handle, its delete registered first; the StackId once CREATE_COMPLETE."""
    box = {}
    ctx.on_cleanup(lambda: box.get("id") and _remove_stack(cfn, box["id"]))
    box["id"] = cfn.create_stack(StackName=name, TemplateBody=_one_handle(label),
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["StackId"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:cloudformation:{re.escape(ctx.region)}:{ctx.account}:"
                        rf"stack/{re.escape(name)}/[0-9a-f]{{8}}(-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}",
                        box["id"]), f"stack {label} has a StackId off the stack-ARN shape: {box['id']!r}"
    status = _await_end(cfn, box["id"])
    assert status == "CREATE_COMPLETE", f"stack {label} create ended {status!r}"
    return box["id"]


def _lookup(cfn, ref: str):
    """The stack DescribeStacks returns for ``ref``; None when no such stack exists."""
    try:
        return cfn.describe_stacks(StackName=ref)["Stacks"][0]
    except ClientError as exc:
        if exc.response["Error"].get("Message") == f"Stack with id {ref} does not exist":
            return None
        raise


def _drop_alias_if_set(cfn, alias: str, owner_id: str) -> None:
    """RemoveAlias when ``alias`` resolves to ``owner_id``; only "does not exist" reads as unset."""
    try:
        found = cfn.describe_stacks(StackName=alias)["Stacks"][0]["StackId"]
    except ClientError as exc:
        if exc.response["Error"].get("Message") == f"Stack with id {alias} does not exist":
            return
        raise
    if found == owner_id:
        cfn.remove_alias(AliasName=alias)


def _poll(read, ok, limit_s: float = 60.0):
    """``read()`` until ``ok`` holds or the limit passes; the last value, for the caller to assert."""
    stop = time.monotonic() + limit_s
    value = read()
    while not ok(value) and time.monotonic() < stop:
        # An alias change reaches stack lookups a moment after the call returns.
        time.sleep(2)
        value = read()
    return value


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """SetAlias with the name of another live stack is refused and that name still resolves to its
    own stack; an unused alias on the same stack is accepted.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_SetAlias.html
    """
    cfn = ctx.client("cloudformation")
    holder = ctx.unique_name("sim2real-cfnalias3-h-")
    taken = ctx.unique_name("sim2real-cfnalias3-t-")
    spare = ctx.unique_name("sim2real-cfnalias3-s-")
    holder_id = _launch(ctx, cfn, holder, "holder")
    taken_id = _launch(ctx, cfn, taken, "taken")

    ctx.on_cleanup(lambda: _drop_alias_if_set(cfn, spare, holder_id))
    accepted = {}
    # An alias the service wrongly accepts would hide behind the other stack's name.
    ctx.on_cleanup(lambda: accepted and cfn.remove_alias(AliasName=taken))
    got = _rejection(lambda: (cfn.set_alias(StackName=holder_id, AliasName=taken),
                              accepted.setdefault("alias", taken)))
    assert got == ("ValidationError", f"Stack {taken} already exists. An alias cannot have the "
                   "same name as an existing stack."), (
        f"SetAlias naming another live stack answered {got!r}")
    still = cfn.describe_stacks(StackName=taken)["Stacks"][0]
    assert (still["StackId"], still.get("Description")) == (taken_id, "taken"), (
        f"after the refusal the name resolves to {(still['StackId'], still.get('Description'))!r}")

    cfn.set_alias(StackName=holder_id, AliasName=spare)
    via = _poll(lambda: _lookup(cfn, spare), lambda r: r is not None)
    assert via is not None, "DescribeStacks never resolved the unused alias"
    assert (via["StackId"], via.get("Description")) == (holder_id, "holder"), (
        f"the unused alias resolves to {(via['StackId'], via.get('Description'))!r}")
    cfn.remove_alias(AliasName=spare)
    _poll(lambda: _lookup(cfn, spare), lambda r: r is None)
    unset = _rejection(lambda: cfn.describe_stacks(StackName=spare))
    assert unset == ("ValidationError", f"Stack with id {spare} does not exist"), (
        f"the removed alias answered {unset!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
