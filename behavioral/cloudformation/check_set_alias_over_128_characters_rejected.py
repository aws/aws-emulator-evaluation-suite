"""set-alias-over-128-characters-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "set-alias-over-128-characters-rejected"
GROUP = "stack-alias"
SERVICES = ["cloudformation"]

_LIMIT = 128
_ENDS = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
         "DELETE_COMPLETE", "DELETE_FAILED"}
_SHELL = json.dumps({"Resources": {"Pin": {"Type": "AWS::CloudFormation::WaitConditionHandle"}}})


def _ended(cf, stack_id: str) -> str:
    deadline = time.monotonic() + 300.0
    while True:
        state = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if state in _ENDS:
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"stack sat at {state!r} for 300s")
        time.sleep(2)


def _gone(cf, stack_id: str) -> None:
    cf.delete_stack(StackName=stack_id)
    state = _ended(cf, stack_id)
    if state != "DELETE_COMPLETE":
        raise AssertionError(f"stack teardown ended {state!r}")


def _unbind(cf, alias: str) -> None:
    try:
        cf.remove_alias(AliasName=alias)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationError":
            raise


def _error_of(fn) -> tuple[str, str]:
    """(code, message) of fn's refusal; an accepted call raises."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"accepted where a refusal was expected: {reply!r}")


def _alias_of(ctx, length: int) -> str:
    base = ctx.unique_name("sim2realLen")
    return (base + "x" * length)[:length]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """SetAlias refuses a 129-character alias and binds nothing, so the stack's single alias slot
    still takes a 128-character alias, which then resolves to the stack.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_SetAlias.html
    """
    cf = ctx.client("cloudformation")
    name = ctx.unique_name("sim2real-aliaslen-")
    over = _alias_of(ctx, _LIMIT + 1)
    at_limit = _alias_of(ctx, _LIMIT)
    stack_id = cf.create_stack(StackName=name, TemplateBody=_SHELL,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _gone(cf, sid))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:cloudformation:{re.escape(ctx.region)}:{re.escape(ctx.account)}:stack/"
        rf"{re.escape(name)}/[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}",
        stack_id,
    ), f"CreateStack answered StackId {stack_id!r}"
    state = _ended(cf, stack_id)
    assert state == "CREATE_COMPLETE", f"create ended {state!r}"

    ctx.on_cleanup(lambda a=over: _unbind(cf, a))
    got = _error_of(lambda: cf.set_alias(StackName=name, AliasName=over))
    assert got == (
        "ValidationError",
        f"1 validation error detected: Value '{over}' at 'aliasName' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_LIMIT}",
    ), f"SetAlias with a {len(over)}-character alias answered {got!r}"

    cf.set_alias(StackName=name, AliasName=at_limit)
    ctx.on_cleanup(lambda a=at_limit: _unbind(cf, a))
    deadline = time.monotonic() + 180.0
    while True:
        try:
            resolved = cf.describe_stacks(StackName=at_limit)["Stacks"][0]["StackId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationError" or time.monotonic() > deadline:
                raise
        time.sleep(2)
    assert resolved == stack_id, (
        f"the {len(at_limit)}-character alias resolves to a stack other than the aliased one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
