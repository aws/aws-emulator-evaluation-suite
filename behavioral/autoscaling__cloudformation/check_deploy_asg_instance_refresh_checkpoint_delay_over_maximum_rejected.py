"""deploy-asg-instance-refresh-checkpoint-delay-over-maximum-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-asg-instance-refresh-checkpoint-delay-over-maximum-rejected"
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

_AMI = "{{resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64}}"
_MAX_DELAY = 172800


def _template(name, revision, delay):
    """One empty group whose instance refresh policy sets a checkpoint delay."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Vpc": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.78.0.0/16"}},
            "Subnet": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Vpc"}, "CidrBlock": "10.78.1.0/24",
                "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]}}},
            "Template": {"Type": "AWS::EC2::LaunchTemplate", "Properties": {"LaunchTemplateData": {
                "ImageId": _AMI, "InstanceType": "t3.micro",
                "TagSpecifications": [{"ResourceType": "instance", "Tags": [
                    {"Key": "sim2real-revision", "Value": revision}]}]}}},
            "Group": {
                "Type": "AWS::AutoScaling::AutoScalingGroup",
                "Properties": {
                    "AutoScalingGroupName": name,
                    "MinSize": "0", "MaxSize": "1", "DesiredCapacity": "0",
                    "VPCZoneIdentifier": [{"Ref": "Subnet"}],
                    "LaunchTemplate": {
                        "LaunchTemplateId": {"Ref": "Template"},
                        "Version": {"Fn::GetAtt": ["Template", "LatestVersionNumber"]}},
                },
                "UpdatePolicy": {"AutoScalingInstanceRefresh": {
                    "Strategy": "Rolling",
                    "Preferences": {"CheckpointPercentages": [100], "CheckpointDelay": delay}}},
            },
        },
        "Outputs": {"Version": {"Value": {"Fn::GetAtt": ["Template", "LatestVersionNumber"]}}},
    })


def _refreshes(asg, name):
    """Every instance refresh of the group, following NextToken (the call has no paginator)."""
    found, kw = [], {"AutoScalingGroupName": name}
    while True:
        page = asg.describe_instance_refreshes(**kw)
        found.extend(page["InstanceRefreshes"])
        if not page.get("NextToken"):
            return found
        kw["NextToken"] = page["NextToken"]


def _group_version(asg, name):
    groups = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(groups) == 1, f"group {name} listed {len(groups)} times"
    return groups[0]["LaunchTemplate"]["Version"]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """An instance refresh policy with CheckpointDelay past 172800 s fails the update and rolls back.

    The group keeps its launch template version and starts no refresh with the bad delay, while
    the same update at 172800 s completes and refreshes with that delay.
    """
    cf = ctx.client("cloudformation")
    asg = ctx.client("autoscaling")
    stack = ctx.unique_name("sim2real-xsvc-irckpt-")
    name = ctx.unique_name("sim2real-xsvc-irckpt-g-")

    stack_id = create_stack(ctx, cf, stack, _template(name, "one", _MAX_DELAY))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    first = _group_version(asg, name)

    cf.update_stack(StackName=stack_id, TemplateBody=_template(name, "two", _MAX_DELAY + 1))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    events = stack_events(cf, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"over-maximum update ended {status!r}: {decisive_rows(events, 'Group')!r}"
    )
    reasons = [e.get("ResourceStatusReason", "") for e in events
               if e["LogicalResourceId"] == "Group" and e["ResourceStatus"] == "UPDATE_FAILED"]
    refusal = (f"Value '{_MAX_DELAY + 1}' at 'preferences.checkpointDelay' failed to satisfy "
               f"constraint: Member must have value less than or equal to {_MAX_DELAY}")
    assert len(reasons) == 1 and refusal in reasons[0], (
        f"the group's failed update does not carry the checkpoint delay bound: {reasons!r}"
    )
    kept = _group_version(asg, name)
    assert kept == first, f"rolled-back group runs version {kept!r}, expected {first!r}"
    seen = [r.get("Preferences", {}).get("CheckpointDelay") for r in _refreshes(asg, name)]
    assert _MAX_DELAY + 1 not in seen, f"a refresh started with the refused delay: {seen!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_template(name, "two", _MAX_DELAY))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "UPDATE_COMPLETE", (
        f"in-range update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    now = _group_version(asg, name)
    assert int(now) > int(first), f"in-range update left the group on version {now!r}"
    done = until(lambda: [r for r in _refreshes(asg, name)
                          if r.get("Preferences", {}).get("CheckpointDelay") == _MAX_DELAY],
                 lambda r: len(r) == 1 and r[0]["Status"] == "Successful", timeout_s=300.0)
    pct = done[0]["Preferences"].get("CheckpointPercentages")
    assert pct == [100], f"refresh with the in-range delay has checkpoints {pct!r}"

    delete_stack(cf, stack_id)
    gone = until(lambda: asg.describe_auto_scaling_groups(
        AutoScalingGroupNames=[name])["AutoScalingGroups"], lambda g: g == [], timeout_s=120.0)
    assert gone == [], f"group {name} still listed after the stack delete: {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
