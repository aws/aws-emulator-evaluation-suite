"""deploy-group-update-without-size-policy-resets-out-of-band-max-size."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-group-update-without-size-policy-resets-out-of-band-max-size"
GROUP = "deploy"
SERVICES = ["autoscaling", "cloudformation"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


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

_IMAGE_SSM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_ONCE_AT = "2098-03-15T12:00:00Z"  # far ahead, so the action exists on the group but never runs


def _body(group_name, launch_name, cooldown):
    """An empty group with no UpdatePolicy, a dated scheduled action and its own network."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"Ami": {"Type": "AWS::SSM::Parameter::Value<AWS::EC2::Image::Id>",
                               "Default": _IMAGE_SSM}},
        "Resources": {
            "Vpc": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.84.0.0/16"}},
            "Subnet": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Vpc"}, "CidrBlock": "10.84.9.0/24",
                "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]}}},
            "Lt": {"Type": "AWS::EC2::LaunchTemplate", "Properties": {
                "LaunchTemplateName": launch_name,
                "LaunchTemplateData": {"ImageId": {"Ref": "Ami"}, "InstanceType": "t3.micro"}}},
            "Asg": {"Type": "AWS::AutoScaling::AutoScalingGroup", "Properties": {
                "AutoScalingGroupName": group_name,
                "MinSize": "0", "MaxSize": "1", "DesiredCapacity": "0",
                "Cooldown": str(cooldown),
                "VPCZoneIdentifier": [{"Ref": "Subnet"}],
                "LaunchTemplate": {"LaunchTemplateId": {"Ref": "Lt"},
                                   "Version": {"Fn::GetAtt": ["Lt", "LatestVersionNumber"]}},
            }},
            "Action": {"Type": "AWS::AutoScaling::ScheduledAction", "Properties": {
                "AutoScalingGroupName": {"Ref": "Asg"}, "MaxSize": 1, "StartTime": _ONCE_AT}},
        },
    })


def _group(asg, group_name):
    found = asg.describe_auto_scaling_groups(
        AutoScalingGroupNames=[group_name])["AutoScalingGroups"]
    assert len(found) == 1, f"expected one group by name, DescribeAutoScalingGroups gave {len(found)}"
    return {k: found[0][k] for k in ("MinSize", "MaxSize", "DesiredCapacity", "DefaultCooldown")}


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """Without the scheduled-action update policy, a stack update of a group that has a scheduled
    action sets a MaxSize raised outside the template back to the template's value.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-attribute-updatepolicy.html
    """
    cf = ctx.client("cloudformation")
    asg = ctx.client("autoscaling")
    stack = ctx.unique_name("sim2real-xsvc-sizereset-")
    group_name = ctx.unique_name("sim2real-xsvc-sizereset-g-")
    launch_name = ctx.unique_name("sim2real-xsvc-sizereset-lt-")

    stack_id = create_stack(ctx, cf, stack, _body(group_name, launch_name, 240))
    status = wait_stack(cf, stack_id, timeout_s=420.0)
    assert status == "CREATE_COMPLETE", (
        f"create ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    first = _group(asg, group_name)
    assert first == {"MinSize": 0, "MaxSize": 1, "DesiredCapacity": 0, "DefaultCooldown": 240}, (
        f"created group reads {first!r}"
    )
    scheduled = paginate(asg, "describe_scheduled_actions", "ScheduledUpdateGroupActions",
                         AutoScalingGroupName=group_name)
    assert [s.get("MaxSize") for s in scheduled] == [1], (
        f"the group carries {len(scheduled)} scheduled action(s): {scheduled!r}"
    )

    # Raise MaxSize directly on the group, outside the template.
    asg.update_auto_scaling_group(AutoScalingGroupName=group_name, MaxSize=2)
    until(lambda: _group(asg, group_name)["MaxSize"], lambda v: v == 2)

    # Only the cooldown changes in the template; the update writes the template's MaxSize back.
    cf.update_stack(StackName=stack_id, TemplateBody=_body(group_name, launch_name, 250))
    status = wait_stack(cf, stack_id, timeout_s=420.0)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    after = _group(asg, group_name)
    assert after == {"MinSize": 0, "MaxSize": 1, "DesiredCapacity": 0, "DefaultCooldown": 250}, (
        f"after a cooldown-only update the group reads {after!r}"
    )

    delete_stack(cf, stack_id)
    left = until(lambda: asg.describe_auto_scaling_groups(
        AutoScalingGroupNames=[group_name])["AutoScalingGroups"], lambda r: not r, timeout_s=180.0)
    assert left == [], f"{len(left)} group(s) still describe after the stack delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
