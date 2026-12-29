"""deploy-scheduled-action-policy-keeps-out-of-band-group-size-on-update."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-scheduled-action-policy-keeps-out-of-band-group-size-on-update"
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

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
# A one-time action dated far ahead: the group "has a scheduled action" but it never fires here.
_SCHEDULE_START = "2099-06-01T00:00:00Z"


def _template(group, lt_name, cooldown, max_size):
    """A zero-instance group in its own subnet, a scheduled action on it, and the size policy."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"Image": {"Type": "AWS::SSM::Parameter::Value<AWS::EC2::Image::Id>",
                                 "Default": _AMI_PARAM}},
        "Resources": {
            "Net": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.83.0.0/16"}},
            "Lane": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Net"}, "CidrBlock": "10.83.4.0/24",
                "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]}}},
            "Launch": {"Type": "AWS::EC2::LaunchTemplate", "Properties": {
                "LaunchTemplateName": lt_name,
                "LaunchTemplateData": {"ImageId": {"Ref": "Image"}, "InstanceType": "t3.micro"}}},
            "Fleet": {
                "Type": "AWS::AutoScaling::AutoScalingGroup",
                "UpdatePolicy": {"AutoScalingScheduledAction": {
                    "IgnoreUnmodifiedGroupSizeProperties": True}},
                "Properties": {
                    "AutoScalingGroupName": group,
                    "MinSize": "0", "MaxSize": str(max_size), "DesiredCapacity": "0",
                    "Cooldown": str(cooldown),
                    "VPCZoneIdentifier": [{"Ref": "Lane"}],
                    "LaunchTemplate": {
                        "LaunchTemplateId": {"Ref": "Launch"},
                        "Version": {"Fn::GetAtt": ["Launch", "LatestVersionNumber"]}},
                }},
            "Later": {"Type": "AWS::AutoScaling::ScheduledAction", "Properties": {
                "AutoScalingGroupName": {"Ref": "Fleet"},
                "DesiredCapacity": 0, "StartTime": _SCHEDULE_START}},
        },
        "Outputs": {"GroupName": {"Value": {"Ref": "Fleet"}}},
    })


def _sizes(asg, group):
    rows = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"]
    assert len(rows) == 1, f"DescribeAutoScalingGroups found {len(rows)} groups for the name"
    g = rows[0]
    return {"MinSize": g["MinSize"], "MaxSize": g["MaxSize"],
            "DesiredCapacity": g["DesiredCapacity"], "DefaultCooldown": g["DefaultCooldown"]}


def _update(cf, stack_id, body):
    cf.update_stack(StackName=stack_id, TemplateBody=body)
    status = wait_stack(cf, stack_id, timeout_s=420.0)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """With IgnoreUnmodifiedGroupSizeProperties true, a stack update keeps a group size set outside
    the template while the template's size values are unchanged, and applies one it does change.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-attribute-updatepolicy.html
    """
    cf = ctx.client("cloudformation")
    asg = ctx.client("autoscaling")
    stack = ctx.unique_name("sim2real-xsvc-schedkeep-")
    group = ctx.unique_name("sim2real-xsvc-schedkeep-g-")
    lt_name = ctx.unique_name("sim2real-xsvc-schedkeep-lt-")

    stack_id = create_stack(ctx, cf, stack, _template(group, lt_name, 300, 1))
    status = wait_stack(cf, stack_id, timeout_s=420.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    assert _sizes(asg, group) == {"MinSize": 0, "MaxSize": 1, "DesiredCapacity": 0,
                                  "DefaultCooldown": 300}, "group does not match the template"
    actions = paginate(asg, "describe_scheduled_actions", "ScheduledUpdateGroupActions",
                       AutoScalingGroupName=group)
    starts = [a["StartTime"].strftime("%Y-%m-%dT%H:%M:%SZ") for a in actions]
    assert starts == [_SCHEDULE_START], f"scheduled actions on the group start at {starts!r}"

    # A size change made outside the template, as a scheduled action would make it.
    asg.update_auto_scaling_group(AutoScalingGroupName=group, MaxSize=2)
    until(lambda: _sizes(asg, group)["MaxSize"], lambda m: m == 2)

    # An update that changes the group but none of its size properties keeps MaxSize 2.
    _update(cf, stack_id, _template(group, lt_name, 301, 1))
    kept = _sizes(asg, group)
    assert kept == {"MinSize": 0, "MaxSize": 2, "DesiredCapacity": 0, "DefaultCooldown": 301}, (
        f"after a cooldown-only update the group reads {kept!r}"
    )

    # A size property the template does change is applied.
    _update(cf, stack_id, _template(group, lt_name, 301, 3))
    applied = _sizes(asg, group)
    assert applied == {"MinSize": 0, "MaxSize": 3, "DesiredCapacity": 0,
                       "DefaultCooldown": 301}, f"after a MaxSize update the group reads {applied!r}"

    delete_stack(cf, stack_id)
    gone = until(lambda: asg.describe_auto_scaling_groups(
        AutoScalingGroupNames=[group])["AutoScalingGroups"], lambda r: r == [], timeout_s=180.0)
    assert gone == [], f"the group still describes after the stack delete: {len(gone)} rows"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
