"""deploy-asg-name-change-replaces-group."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-asg-name-change-replaces-group"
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
_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _template(subnet, group_name, max_size):
    """One empty, explicitly named group launched from a stack-owned launch template."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"Image": {"Type": "AWS::SSM::Parameter::Value<AWS::EC2::Image::Id>",
                                 "Default": _IMAGE_PARAMETER}},
        "Resources": {
            "Template": {"Type": "AWS::EC2::LaunchTemplate", "Properties": {
                "LaunchTemplateData": {"ImageId": {"Ref": "Image"}, "InstanceType": "t3.micro"}}},
            "Fleet": {"Type": "AWS::AutoScaling::AutoScalingGroup", "Properties": {
                "AutoScalingGroupName": group_name,
                "MinSize": "0", "MaxSize": str(max_size), "DesiredCapacity": "0",
                "VPCZoneIdentifier": [subnet],
                "LaunchTemplate": {"LaunchTemplateId": {"Ref": "Template"},
                                   "Version": {"Fn::GetAtt": ["Template", "LatestVersionNumber"]}},
            }},
        },
        "Outputs": {"FleetName": {"Value": {"Ref": "Fleet"}}},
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


def _apply(cf, stack_id, cs_id):
    """Execute a staged change set and require the stack to settle at UPDATE_COMPLETE."""
    cf.execute_change_set(ChangeSetName=cs_id)
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cf, stack_id), 'Fleet')!r}"
    )


def _recreation(change):
    """``(attribute, property, RequiresRecreation)`` of each detail of one resource change."""
    return sorted((d["Target"]["Attribute"], d["Target"].get("Name"),
                   d["Target"].get("RequiresRecreation")) for d in change.get("Details", []))


def _assert_group_arn(ctx, arn, name):
    """A group ARN names its Region, account, a UUID and the group's own name."""
    assert re.fullmatch(
        rf"arn:[^:]+:autoscaling:{re.escape(ctx.region)}:{ctx.account}:autoScalingGroup:{_UUID}"
        rf":autoScalingGroupName/{re.escape(name)}", arn
    ), f"group ARN of {len(arn)} chars does not name group {name!r}"


def _groups(asg, *names):
    """``{name: (ARN, MaxSize)}`` of the groups among ``names`` Auto Scaling describes."""
    return {g["AutoScalingGroupName"]: (g["AutoScalingGroupARN"], g["MaxSize"])
            for g in paginate(asg, "describe_auto_scaling_groups", "AutoScalingGroups",
                              AutoScalingGroupNames=list(names))}


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Renaming an Auto Scaling group replaces it; raising MaxSize updates the same group.

    The change sets mark Replacement False then True; Auto Scaling keeps the ARN through the
    MaxSize edit, then serves only the new name with a new ARN and the edited MaxSize.
    """
    cf = ctx.client("cloudformation")
    asg = ctx.client("autoscaling")
    stack = ctx.unique_name("sim2real-xsvc-asgname-")
    before = ctx.unique_name("sim2real-xsvc-asgname-a-")
    after = ctx.unique_name("sim2real-xsvc-asgname-b-")
    subnet = ctx.network().subnet_ids[0]

    stack_id = create_stack(ctx, cf, stack, _template(subnet, before, 1))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    assert stack_outputs(cf, stack_id)["FleetName"] == before, "Ref is not the declared name"
    created = until(lambda: _groups(asg, before), lambda r: before in r)
    first_arn = created[before][0]
    _assert_group_arn(ctx, first_arn, before)
    assert created[before][1] == 1, f"created group has MaxSize {created[before][1]!r}"

    # Control: MaxSize is mutable, so the same group is updated in place.
    cs_id, changes = _staged_update(cf, stack_id, _template(subnet, before, 2), "raise-max")
    change = changes.get("Fleet", {})
    staged = (change.get("Action"), change.get("Replacement"), _recreation(change))
    assert staged == ("Modify", "False", [("Properties", "MaxSize", "Never")]), (
        f"in-place change set stages the group as {staged!r}"
    )
    _apply(cf, stack_id, cs_id)
    raised = until(lambda: _groups(asg, before), lambda r: r.get(before, ("", 0))[1] == 2)
    assert raised == {before: (first_arn, 2)}, "the MaxSize edit did not keep the group's ARN"

    # The create-only name: a new group under the new name, the old one deleted.
    cs_id, changes = _staged_update(cf, stack_id, _template(subnet, after, 2), "rename")
    change = changes.get("Fleet", {})
    staged = (change.get("Action"), change.get("Replacement"), _recreation(change))
    assert staged == ("Modify", "True", [("Properties", "AutoScalingGroupName", "Always")]), (
        f"renaming change set stages the group as {staged!r}"
    )
    _apply(cf, stack_id, cs_id)
    assert stack_outputs(cf, stack_id)["FleetName"] == after, "Ref did not move to the new name"
    renamed = until(lambda: _groups(asg, before, after),
                    lambda r: after in r and before not in r)
    _assert_group_arn(ctx, renamed[after][0], after)
    assert renamed[after][1] == 2, f"replacement group has MaxSize {renamed[after][1]!r}"
    assert renamed[after][0] != first_arn, "the replacement group reuses the original ARN"

    delete_stack(cf, stack_id)
    gone = until(lambda: _groups(asg, before, after), lambda r: not r)
    assert gone == {}, f"groups still described after the stack delete: {sorted(gone)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
