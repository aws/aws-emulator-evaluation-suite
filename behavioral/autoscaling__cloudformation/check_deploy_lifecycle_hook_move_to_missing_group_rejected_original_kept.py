"""deploy-lifecycle-hook-move-to-missing-group-rejected-original-kept."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-lifecycle-hook-move-to-missing-group-rejected-original-kept"
GROUP = "deploy"
SERVICES = ["autoscaling", "cloudformation"]

# CloudFormation helpers

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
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
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


# ---- Check-specific: the template, then run(). ----

_IMAGE_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_HANDLER_CODE = re.compile(r"HandlerErrorCode: (?P<code>[A-Za-z]+)\)$")


def _template(subnet, target):
    """Two empty groups and one generated-name launch hook on the group ``target``."""
    def group():
        return {"Type": "AWS::AutoScaling::AutoScalingGroup", "Properties": {
            "MinSize": "0", "MaxSize": "1", "DesiredCapacity": "0",
            "VPCZoneIdentifier": [subnet],
            "LaunchTemplate": {"LaunchTemplateId": {"Ref": "Template"},
                               "Version": {"Fn::GetAtt": ["Template", "LatestVersionNumber"]}},
        }}

    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"Image": {"Type": "AWS::SSM::Parameter::Value<AWS::EC2::Image::Id>",
                                 "Default": _IMAGE_PARAMETER}},
        "Resources": {
            "Template": {"Type": "AWS::EC2::LaunchTemplate", "Properties": {
                "LaunchTemplateData": {"ImageId": {"Ref": "Image"}, "InstanceType": "t3.micro"}}},
            "Origin": group(),
            "Destination": group(),
            "Hook": {"Type": "AWS::AutoScaling::LifecycleHook", "Properties": {
                "AutoScalingGroupName": target,
                "LifecycleTransition": "autoscaling:EC2_INSTANCE_LAUNCHING",
                "HeartbeatTimeout": 120,
                "DefaultResult": "ABANDON",
            }},
        },
        "Outputs": {"OriginName": {"Value": {"Ref": "Origin"}},
                    "DestinationName": {"Value": {"Ref": "Destination"}},
                    "HookName": {"Value": {"Ref": "Hook"}}},
    })


def _staged_update(cf, stack_id, template, label):
    """Stage ``template`` as an UPDATE change set; return its id and its changes by logical id."""
    cs_id = cf.create_change_set(StackName=stack_id, ChangeSetName=label,
                                 ChangeSetType="UPDATE", TemplateBody=template)["Id"]
    desc = until(lambda: cf.describe_change_set(ChangeSetName=cs_id),
                 lambda d: d["Status"] in ("CREATE_COMPLETE", "FAILED"), timeout_s=120.0)
    assert desc["Status"] == "CREATE_COMPLETE", (
        f"change set {label} ended {desc['Status']!r}: {desc.get('StatusReason')!r}"
    )
    return cs_id, {c["ResourceChange"]["LogicalResourceId"]: c["ResourceChange"]
                   for c in desc["Changes"]}


def _recreation(change):
    """``(attribute, property, RequiresRecreation)`` of each detail of one resource change."""
    return sorted((d["Target"]["Attribute"], d["Target"].get("Name"),
                   d["Target"].get("RequiresRecreation")) for d in change.get("Details", []))


def _assert_hook_name(stack, name):
    """A generated hook name is the stack name, the logical id and a suffix, within 255 chars."""
    assert re.fullmatch(rf"{re.escape(stack)}-Hook-[A-Za-z0-9]+", name) and len(name) <= 255, (
        f"generated hook name of {len(name)} chars is not <stack>-Hook-<suffix>"
    )


def _hooks_on(asg, group):
    """``{hook name: (transition, heartbeat, default result)}`` of every hook on ``group``."""
    return {h["LifecycleHookName"]: (h["LifecycleTransition"], h["HeartbeatTimeout"],
                                     h["DefaultResult"])
            for h in asg.describe_lifecycle_hooks(AutoScalingGroupName=group)["LifecycleHooks"]}


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Moving a lifecycle hook to a group that does not exist fails and keeps the original hook.

    The group change requires replacement; the replacement's create is refused, the update rolls
    back with the hook intact on its group, and the same move to an existing group replaces it.
    """
    cf = ctx.client("cloudformation")
    asg = ctx.client("autoscaling")
    stack = ctx.unique_name("sim2real-xsvc-hookmove-")
    missing = ctx.unique_name("sim2real-xsvc-nogroup-")
    subnet = ctx.network().subnet_ids[0]
    shape = ("autoscaling:EC2_INSTANCE_LAUNCHING", 120, "ABANDON")

    stack_id = create_stack(ctx, cf, stack, _template(subnet, {"Ref": "Origin"}))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    origin, destination, hook = out["OriginName"], out["DestinationName"], out["HookName"]
    _assert_hook_name(stack, hook)
    held = until(lambda: _hooks_on(asg, origin), lambda r: hook in r)
    assert held == {hook: shape}, f"origin group holds {held!r}"

    # Break one thing: the hook's group becomes a name no group has.
    cs_id, changes = _staged_update(cf, stack_id, _template(subnet, missing), "to-missing")
    change = changes.get("Hook", {})
    staged = (change.get("Action"), change.get("Replacement"), _recreation(change))
    assert staged == ("Modify", "True", [("Properties", "AutoScalingGroupName", "Always")]), (
        f"group-moving change set stages the hook as {staged!r}"
    )
    events_before = len(stack_events(cf, stack_id))
    cf.execute_change_set(ChangeSetName=cs_id)
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"move to a missing group ended {status!r}"
    refused = [e for e in stack_events(cf, stack_id)[events_before:]
               if e["LogicalResourceId"] == "Hook" and e["ResourceStatus"] == "UPDATE_FAILED"]
    assert len(refused) == 1, f"expected one UPDATE_FAILED hook row, got {len(refused)}"
    reason = refused[0].get("ResourceStatusReason") or ""
    code = _HANDLER_CODE.search(reason)
    assert code is not None and code["code"] == "InvalidRequest", (
        f"hook replacement refused with handler code {code and code['code']!r}"
    )
    assert missing in reason, "the hook replacement's refusal does not name the missing group"
    still = until(lambda: _hooks_on(asg, origin), lambda r: hook in r)
    assert still == {hook: shape}, f"origin group after the rollback holds {still!r}"
    on_destination = _hooks_on(asg, destination)
    assert on_destination == {}, f"destination group holds {sorted(on_destination)!r}"
    kept = stack_outputs(cf, stack_id)["HookName"]
    assert kept == hook, "the rolled-back stack's Ref no longer names the original hook"

    # Restore the one broken thing: the same move to a group that exists replaces the hook.
    cs_id, _ = _staged_update(cf, stack_id, _template(subnet, {"Ref": "Destination"}),
                              "to-destination")
    cf.execute_change_set(ChangeSetName=cs_id)
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"move to an existing group ended {status!r}: "
        f"{decisive_rows(stack_events(cf, stack_id), 'Hook')!r}"
    )
    replacement = stack_outputs(cf, stack_id)["HookName"]
    _assert_hook_name(stack, replacement)
    assert replacement != hook, "the replacement hook kept the original generated name"
    arrived = until(lambda: _hooks_on(asg, destination), lambda r: replacement in r)
    assert arrived == {replacement: shape}, f"destination group holds {arrived!r}"
    left = until(lambda: _hooks_on(asg, origin), lambda r: not r)
    assert left == {}, f"origin group still holds {sorted(left)!r} after the replacement"

    delete_stack(cf, stack_id)
    groups = until(lambda: paginate(asg, "describe_auto_scaling_groups", "AutoScalingGroups",
                                    AutoScalingGroupNames=[origin, destination]), lambda r: not r)
    assert groups == [], f"{len(groups)} groups still described after the stack delete"
    hooks = {g: _hooks_on(asg, g) for g in (origin, destination)}
    assert hooks == {origin: {}, destination: {}}, f"hooks after the stack delete: {hooks!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
