"""stack-alias-resolves-reads-and-updates-until-removed."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stack-alias-resolves-reads-and-updates-until-removed"
GROUP = "stack-alias"
SERVICES = ["cloudformation"]

_HANDLE = {"Handle": {"Type": "AWS::CloudFormation::WaitConditionHandle"}}


def _body(marker: str | None = None) -> str:
    doc: dict = {"Resources": _HANDLE}
    if marker is not None:
        doc["Outputs"] = {"Marker": {"Value": marker}}
    return json.dumps(doc)


def _stack_arn(ctx, name: str) -> str:
    """Full pattern of the ARN CloudFormation gives stack ``name`` in this Region and account."""
    return (rf"arn:[^:]+:cloudformation:{re.escape(ctx.region)}:{ctx.account}:stack/{re.escape(name)}/"
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 600.0 if left is None else left
    return time.monotonic() + max(10.0, min(cap, left - 60.0))


def _drop_stack(cf, stack_id: str) -> None:
    """Delete by stack id (never by a name an alias could answer for) and wait for it to go."""
    cf.delete_stack(StackName=stack_id)
    cf.get_waiter("stack_delete_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _lookup(cf, name: str):
    """The stack ``name`` resolves to, or the (code, message) DescribeStacks refuses it with."""
    try:
        return cf.describe_stacks(StackName=name)["Stacks"][0]
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")


def _until(ctx, read, done, what: str):
    """Poll ``read`` until ``done`` holds on its answer; raise naming the last answer on timeout."""
    end = _deadline(ctx, 120.0)
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > end:
            raise AssertionError(f"{what}: last answer {got!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack alias answers for the stack in reads and in UpdateStack, the stack name still works,
    and once RemoveAlias runs the alias resolves to nothing while the stack keeps its id.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_SetAlias.html
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_RemoveAlias.html
    """
    cf = ctx.client("cloudformation")
    name = ctx.unique_name("sim2real-alias-stk-")
    alias = ctx.unique_name("sim2real-alias-nm-")

    stack_id = cf.create_stack(StackName=name, TemplateBody=_body(),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop_stack(cf, sid))
    assert re.fullmatch(_stack_arn(ctx, name), stack_id or ""), (
        "CreateStack's StackId is not the stack's ARN in this Region and account")
    cf.get_waiter("stack_create_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    cf.set_alias(StackName=name, AliasName=alias)
    ctx.on_cleanup(lambda a=alias: cf.remove_alias(AliasName=a))

    via_alias = _until(ctx, lambda: _lookup(cf, alias), lambda s: isinstance(s, dict),
                       "the alias never resolved to the stack")
    got = (via_alias["StackId"] == stack_id, via_alias["StackName"], via_alias.get("AliasName"))
    assert got == (True, name, alias), (
        f"DescribeStacks by alias: expected the stack's own id, name and alias, got {got!r}")
    by_name = _until(ctx, lambda: cf.describe_stacks(StackName=name)["Stacks"][0],
                     lambda s: s.get("AliasName") == alias, "DescribeStacks by name never showed the alias")
    assert (by_name["StackId"], by_name.get("AliasName")) == (stack_id, alias), (
        f"DescribeStacks by name after SetAlias: {(by_name['StackId'] == stack_id, by_name.get('AliasName'))!r}")

    template = cf.get_template(StackName=alias)["TemplateBody"]
    assert template == json.loads(_body()), f"GetTemplate by alias returned {template!r}"
    resources = cf.describe_stack_resources(StackName=alias)["StackResources"]
    rows = [(r["StackId"] == stack_id, r["LogicalResourceId"]) for r in resources]
    assert rows == [(True, "Handle")], f"DescribeStackResources by alias: {len(rows)} row(s), {rows!r}"

    # A mutation through the alias lands on the stack, read back through its name.
    marker = uuid.uuid4().hex
    updated = cf.update_stack(StackName=alias, TemplateBody=_body(marker))
    assert updated["StackId"] == stack_id, "UpdateStack by alias answered for a different stack"
    cf.get_waiter("stack_update_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    after = cf.describe_stacks(StackName=name)["Stacks"][0]
    outputs = [(o["OutputKey"], o["OutputValue"]) for o in after.get("Outputs", [])]
    assert (after["StackStatus"], outputs) == ("UPDATE_COMPLETE", [("Marker", marker)]), (
        f"after UpdateStack by alias the stack reads {after['StackStatus']!r} with outputs {outputs!r}")

    cf.remove_alias(AliasName=alias)
    gone = _until(ctx, lambda: _lookup(cf, alias), lambda s: isinstance(s, tuple),
                  "the removed alias still resolves to a stack")
    want = ("ValidationError", f"Stack with id {alias} does not exist")
    assert gone == want, f"DescribeStacks by a removed alias: expected {want!r}, got {gone!r}"

    kept = _until(ctx, lambda: cf.describe_stacks(StackName=name)["Stacks"][0],
                  lambda s: "AliasName" not in s, "the stack still reports the removed alias")
    assert (kept["StackId"], kept["StackStatus"]) == (stack_id, "UPDATE_COMPLETE"), (
        f"the stack after RemoveAlias: {(kept['StackId'] == stack_id, kept['StackStatus'])!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
