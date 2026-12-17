"""deploy-scaling-policy-template-policy-name-kept-and-read-by-getatt."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-scaling-policy-template-policy-name-kept-and-read-by-getatt"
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

_IMAGE = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _policy_template(subnet, group, policy_name=None):
    """Launch template, an empty group and one simple scaling policy, optionally naming it."""
    policy = {"AutoScalingGroupName": {"Ref": "Group"}, "PolicyType": "SimpleScaling",
              "AdjustmentType": "ChangeInCapacity", "ScalingAdjustment": 1, "Cooldown": "60"}
    if policy_name is not None:
        policy["PolicyName"] = policy_name
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"Image": {"Type": "AWS::SSM::Parameter::Value<AWS::EC2::Image::Id>",
                                 "Default": _IMAGE}},
        "Resources": {
            "Template": {"Type": "AWS::EC2::LaunchTemplate", "Properties": {
                "LaunchTemplateData": {"ImageId": {"Ref": "Image"},
                                       "InstanceType": "t3.micro"}}},
            "Group": {"Type": "AWS::AutoScaling::AutoScalingGroup", "Properties": {
                "AutoScalingGroupName": group, "MinSize": "0", "MaxSize": "1",
                "DesiredCapacity": "0", "VPCZoneIdentifier": [subnet],
                "LaunchTemplate": {"LaunchTemplateId": {"Ref": "Template"},
                                   "Version": {"Fn::GetAtt": ["Template",
                                                              "LatestVersionNumber"]}}}},
            "Scale": {"Type": "AWS::AutoScaling::ScalingPolicy", "Properties": policy},
        },
        "Outputs": {"PolicyName": {"Value": {"Fn::GetAtt": ["Scale", "PolicyName"]}}},
    })


def _policy_names(asc, group):
    rows = paginate(asc, "describe_policies", "ScalingPolicies", AutoScalingGroupName=group)
    return sorted(p["PolicyName"] for p in rows)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A scaling policy keeps the PolicyName its template sets, and GetAtt PolicyName reads it.

    Without one the service names the policy itself, and GetAtt reads that name instead.
    """
    cf = ctx.client("cloudformation")
    asc = ctx.client("autoscaling")
    subnet = ctx.network().subnet_ids[0]
    auto_stack = ctx.unique_name("sim2real-xsvc-polnm-auto-")
    named_stack = ctx.unique_name("sim2real-xsvc-polnm-set-")
    auto_group, named_group = f"{auto_stack}-asg", f"{named_stack}-asg"
    chosen = f"{named_stack}-scale-out"

    auto_id = create_stack(ctx, cf, auto_stack, _policy_template(subnet, auto_group))
    named_id = create_stack(ctx, cf, named_stack, _policy_template(subnet, named_group, chosen))
    for stack_id in (auto_id, named_id):
        status = wait_stack(cf, stack_id, timeout_s=600.0)
        assert status == "CREATE_COMPLETE", (
            f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
        )

    listed = until(lambda: _policy_names(asc, named_group), bool)
    got = stack_outputs(cf, named_id)["PolicyName"]
    assert (listed, got) == ([chosen], chosen), (
        f"named stack: group lists {listed!r}, GetAtt PolicyName {got!r}, template set {chosen!r}"
    )
    arn = cf.describe_stack_resource(StackName=named_id, LogicalResourceId="Scale")
    arn = arn["StackResourceDetail"]["PhysicalResourceId"]
    assert arn.endswith(f":autoScalingGroupName/{named_group}:policyName/{chosen}"), (
        f"named policy's physical id {arn!r} does not end in its group and chosen name"
    )

    listed = until(lambda: _policy_names(asc, auto_group), bool)
    got = stack_outputs(cf, auto_id)["PolicyName"]
    assert listed == [got], f"unnamed stack: group lists {listed!r}, GetAtt PolicyName {got!r}"
    assert got.startswith(f"{auto_stack}-Scale-"), (
        f"service-chosen policy name {got!r} does not start with the stack and logical id"
    )

    delete_stack(cf, named_id)
    left = asc.describe_auto_scaling_groups(AutoScalingGroupNames=[named_group])
    assert left["AutoScalingGroups"] == [], f"named stack's group still listed: {left!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
