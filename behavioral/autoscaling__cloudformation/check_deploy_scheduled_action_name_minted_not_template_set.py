"""deploy-scheduled-action-name-minted-not-template-set."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-scheduled-action-name-minted-not-template-set"
GROUP = "deploy"
SERVICES = ["autoscaling", "cloudformation"]

# CloudFormation helpers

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


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )



_AMI = "{{resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64}}"
_INSTANCE_TYPE = "t3.micro"


def _subnet_for(ctx):
    """A subnet of the run's network in the first zone that offers the launch template's type."""
    offered = {o["Location"] for o in ctx.client("ec2").describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
    )["InstanceTypeOfferings"]}
    net = ctx.network()
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network offers {_INSTANCE_TYPE}: {sorted(offered)!r}"
    return net.subnets[zones[0]]


def _group(name, subnet_id):
    """An empty group (all sizes 0) so no instance ever launches into it or a warm pool."""
    return {"Type": "AWS::AutoScaling::AutoScalingGroup", "Properties": {
        "AutoScalingGroupName": name, "MinSize": "0", "MaxSize": "0", "DesiredCapacity": "0",
        "VPCZoneIdentifier": [subnet_id],
        "LaunchTemplate": {"LaunchTemplateId": {"Ref": "LaunchTemplate"},
                           "Version": {"Fn::GetAtt": ["LaunchTemplate", "LatestVersionNumber"]}},
    }}


def _launch_template():
    return {"Type": "AWS::EC2::LaunchTemplate", "Properties": {
        "LaunchTemplateData": {"ImageId": _AMI, "InstanceType": _INSTANCE_TYPE}}}


_SIZES = {"MinSize": 0, "MaxSize": 0, "DesiredCapacity": 0}
_RECURRENCE = "0 3 1 1 *"


def _template(group, subnet_id, requested_name):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "LaunchTemplate": _launch_template(),
            "Group": _group(group, subnet_id),
            "Action": {"Type": "AWS::AutoScaling::ScheduledAction", "Properties": {
                "AutoScalingGroupName": {"Ref": "Group"},
                "ScheduledActionName": requested_name,
                "Recurrence": _RECURRENCE, **_SIZES,
            }},
        },
        "Outputs": {
            "ActionRef": {"Value": {"Ref": "Action"}},
            "ActionName": {"Value": {"Fn::GetAtt": ["Action", "ScheduledActionName"]}},
        },
    })


def _assert_minted(name, stack):
    """The minted name: the stack name's first 6 characters, the logical id's first 5 and a
    12-character generated suffix of capitals and digits."""
    shape = rf"{re.escape(stack[:6])}-Actio-[A-Z0-9]{{12}}"
    assert isinstance(name, str) and re.fullmatch(shape, name), (
        f"minted action name {name!r} does not match {shape!r}"
    )


def _actions(asg, group, **kw):
    return paginate(asg, "describe_scheduled_actions", "ScheduledUpdateGroupActions",
                    AutoScalingGroupName=group, **kw)


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A ScheduledAction's name is minted by the stack; a template's ScheduledActionName is ignored.

    Ref and GetAtt ScheduledActionName both equal the one action Auto Scaling lists for the group,
    and no action carries the name the template asked for.
    """
    cf = ctx.client("cloudformation")
    asg = ctx.client("autoscaling")
    subnet_id = _subnet_for(ctx)
    stack = ctx.unique_name("sim2real-xsvc-saname-")
    group = ctx.unique_name("sim2real-xsvc-saname-g-")
    requested = ctx.unique_name("sim2real-xsvc-saname-want-")

    stack_id = create_stack(ctx, cf, stack, _template(group, subnet_id, requested))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    rows = validation_rows(cf, stack_id)
    assert rows == [], f"the read-only property raised validation rows {rows!r}"
    out = stack_outputs(cf, stack_id)
    _assert_minted(out["ActionRef"], stack)
    assert out["ActionName"] == out["ActionRef"], (
        f"GetAtt ScheduledActionName {out['ActionName']!r} != Ref {out['ActionRef']!r}"
    )
    assert out["ActionRef"] != requested, "the action took the template's ScheduledActionName"

    listed = until(lambda: _actions(asg, group), lambda a: len(a) == 1)
    got = {k: listed[0].get(k) for k in ("ScheduledActionName", "AutoScalingGroupName",
                                          "Recurrence", "MinSize", "MaxSize", "DesiredCapacity")}
    want = {"ScheduledActionName": out["ActionRef"], "AutoScalingGroupName": group,
            "Recurrence": _RECURRENCE, **_SIZES}
    assert got == want, f"DescribeScheduledActions reads {got!r}, expected {want!r}"
    by_requested = _actions(asg, group, ScheduledActionNames=[requested])
    assert by_requested == [], f"an action answers to the requested name: {by_requested!r}"

    delete_stack(cf, stack_id)
    groups = until(
        lambda: asg.describe_auto_scaling_groups(
            AutoScalingGroupNames=[group])["AutoScalingGroups"],
        lambda g: g == [],
    )
    assert groups == [], f"group still listed after the stack delete: {groups!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
