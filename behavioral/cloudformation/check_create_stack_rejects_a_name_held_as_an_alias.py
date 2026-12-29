"""create-stack-rejects-a-name-held-as-an-alias."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-stack-rejects-a-name-held-as-an-alias"
GROUP = "stack-alias"
SERVICES = ["cloudformation"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it."""
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId and wait; raise unless DELETE_COMPLETE. Safe to call twice."""
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack {stack_id} delete ended {status!r}")


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name>; its delete is registered before the call."""
    created = {}
    ctx.on_cleanup(lambda: created.get("StackId") and delete_stack(cf, created["StackId"]))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    arn = (rf"arn:aws:cloudformation:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
           rf":stack/{re.escape(name)}/[0-9a-f]{{8}}(-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}")
    assert re.fullmatch(arn, created["StackId"]), (
        f"CreateStack StackId for {name} is not a stack ARN in this account and Region"
    )
    return created["StackId"]


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _resolve(cf, name, stack_id, timeout_s=60.0):
    """Poll DescribeStacks(StackName=name) every 2 s until it answers exactly ``stack_id``.

    A name not yet resolvable answers "does not exist"; any other error propagates.
    """
    deadline = time.monotonic() + timeout_s
    seen = None
    while True:
        try:
            stacks = cf.describe_stacks(StackName=name)["Stacks"]
            seen = [s["StackId"] for s in stacks]
            if seen == [stack_id]:
                return stacks[0]
        except ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) != (
                    "ValidationError", f"Stack with id {name} does not exist"):
                raise
            seen = err.get("Message")
        if time.monotonic() > deadline:
            raise AssertionError(f"{name} resolves to {seen!r}, expected only {stack_id!r}")
        time.sleep(2)


def _unresolved(cf, name, timeout_s=60.0):
    """Poll DescribeStacks(StackName=name) every 2 s until it is refused; return the refusal."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            seen = [s["StackId"] for s in cf.describe_stacks(StackName=name)["Stacks"]]
        except ClientError as exc:
            return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
        if time.monotonic() > deadline:
            raise AssertionError(f"{name} still resolves to {seen!r} after {timeout_s:.0f}s")
        time.sleep(2)


def _drop_alias(cf, alias):
    """A cleanup removing ``alias``.

    RemoveAlias answers success for an alias that is not set, so any error it raises is a failure.
    """
    return lambda: cf.remove_alias(AliasName=alias)


def _template():
    return json.dumps({"Resources": {"Marker": {"Type": "AWS::CloudFormation::WaitConditionHandle"}}})


_REFUSED = ("AlreadyExistsException", "Alias {alias} already exists")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStack refuses a stack name that an active alias holds; the alias keeps its stack.

    After RemoveAlias the identical CreateStack is accepted as a new, distinct stack.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_SetAlias.html
    """
    cf = ctx.client("cloudformation")
    name = ctx.unique_name("sim2real-behav-cfnalias-cs-")
    alias = ctx.unique_name("sim2real-behav-cfnalias-cs-al-")

    stack_id = create_stack(ctx, cf, name, _template())
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}"
    cf.set_alias(StackName=name, AliasName=alias)
    ctx.on_cleanup(_drop_alias(cf, alias))
    _resolve(cf, alias, stack_id)

    refused = {}

    def _attempt():
        resp = cf.create_stack(StackName=alias, TemplateBody=_template(),
                               Tags=[{"Key": "sim2real", "Value": alias}])
        refused["StackId"] = resp["StackId"]
        ctx.on_cleanup(lambda sid=resp["StackId"]: delete_stack(cf, sid))
        return resp

    got = _refusal(_attempt)
    want = (_REFUSED[0], _REFUSED[1].format(alias=alias, stack=name))
    assert got == want, f"CreateStack under an alias answered {got!r}, expected {want!r}"

    via = cf.describe_stacks(StackName=alias)["Stacks"]
    assert [s["StackId"] for s in via] == [stack_id], (
        f"the alias resolves to {[s['StackId'] for s in via]!r}, expected {stack_id!r}"
    )

    cf.remove_alias(AliasName=alias)
    gone = _unresolved(cf, alias)
    assert gone == ("ValidationError", f"Stack with id {alias} does not exist"), (
        f"the removed alias answered {gone!r}"
    )
    new_id = create_stack(ctx, cf, alias, _template())
    status = wait_stack(cf, new_id)
    assert status == "CREATE_COMPLETE", f"stack under the freed name ended {status!r}"
    assert new_id != stack_id, "the freed name created no new stack"
    named = cf.describe_stacks(StackName=alias)["Stacks"]
    assert [(s["StackId"], s["StackName"]) for s in named] == [(new_id, alias)], (
        f"the freed name now resolves to {[(s['StackId'], s['StackName']) for s in named]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
