"""deploy-rolling-update-min-instances-in-service-at-max-size-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-rolling-update-min-instances-in-service-at-max-size-rejected"
GROUP = "deploy"
SERVICES = ["autoscaling", "cloudformation", "ec2"]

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

_AMI_REF = "{{resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64}}"
_TYPE = "t3.micro"


def _template(stack, zone, launch_id, min_in_service):
    """One-instance group of MaxSize 1 whose launch template's logical id is ``launch_id``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Network": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.74.0.0/24"}},
            "Subnet": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Network"}, "CidrBlock": "10.74.0.0/26", "AvailabilityZone": zone,
            }},
            launch_id: {"Type": "AWS::EC2::LaunchTemplate", "Properties": {
                "LaunchTemplateName": f"{stack}-{launch_id.lower()}",
                "LaunchTemplateData": {"ImageId": _AMI_REF, "InstanceType": _TYPE},
            }},
            "Group": {
                "Type": "AWS::AutoScaling::AutoScalingGroup",
                "UpdatePolicy": {"AutoScalingRollingUpdate": {
                    "MinInstancesInService": min_in_service, "MaxBatchSize": 1,
                    "PauseTime": "PT0S",
                }},
                "Properties": {
                    "AutoScalingGroupName": stack,
                    "MinSize": "1", "MaxSize": "1", "DesiredCapacity": "1",
                    "VPCZoneIdentifier": [{"Ref": "Subnet"}],
                    "LaunchTemplate": {
                        "LaunchTemplateId": {"Ref": launch_id},
                        "Version": {"Fn::GetAtt": [launch_id, "LatestVersionNumber"]},
                    },
                    "Tags": [{"Key": "sim2real", "Value": stack, "PropagateAtLaunch": True}],
                },
            },
        },
        "Outputs": {
            "GroupName": {"Value": {"Ref": "Group"}},
            "TemplateId": {"Value": {"Ref": launch_id}},
        },
    })


def _zone_for(ec2, want):
    offered = {o["Location"] for o in paginate(
        ec2, "describe_instance_type_offerings", "InstanceTypeOfferings",
        LocationType="availability-zone", Filters=[{"Name": "instance-type", "Values": [want]}])}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available zone offers {want!r}; offered {sorted(offered)!r}"
    return usable[0]


def _members(asg, group):
    """(instance id, launch template id, lifecycle state) of each group member, sorted."""
    groups = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"]
    assert len(groups) == 1, f"DescribeAutoScalingGroups({group!r}) returned {len(groups)} groups"
    return sorted((i["InstanceId"], i["LaunchTemplate"]["LaunchTemplateId"], i["LifecycleState"])
                  for i in groups[0]["Instances"])


def _state(ec2, instance_id):
    inst = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    return inst["State"]["Name"]


def _budget(ctx, own_s):
    left = ctx.time_left()
    return own_s if left is None else max(5.0, min(own_s, left - 180.0))


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:deploy", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A rolling update whose MinInstancesInService is not below the group's MaxSize fails and rolls
    back, keeping the instance; the same update with MinInstancesInService 0 replaces it.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-attribute-updatepolicy.html
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    stack = ctx.unique_name("sim2real-xsvc-cfnrollmin-")
    zone = _zone_for(ec2, _TYPE)

    stack_id = create_stack(ctx, cf, stack, _template(stack, zone, "LaunchFirst", 1))
    status = wait_stack(cf, stack_id, timeout_s=_budget(ctx, 600.0))
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    first = stack_outputs(cf, stack_id)
    members = until(lambda: _members(asg, stack), lambda m: [s for *_, s in m] == ["InService"],
                    timeout_s=_budget(ctx, 300.0))
    old_id = members[0][0]
    assert members == [(old_id, first["TemplateId"], "InService")], f"group members {members!r}"

    # The one break: MinInstancesInService 1 equals MaxSize 1 when the rolling update starts.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(stack, zone, "LaunchSecond", 1))
    status = wait_stack(cf, stack_id, timeout_s=_budget(ctx, 900.0))
    events = stack_events(cf, stack_id)
    starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
              and e["ResourceStatus"] == "UPDATE_IN_PROGRESS"]
    rows = decisive_rows(events[starts[-1]:], "Group")
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"refused update ended {status!r}: {rows!r}"
    assert rows[0] == ("Group", "UPDATE_FAILED"), f"group rows of the refused update {rows!r}"
    # The group's failure names the rolling-update setting at fault, not a launch or capacity error.
    reasons = [e.get("ResourceStatusReason", "") for e in events[starts[-1]:]
               if e["LogicalResourceId"] == "Group" and e["ResourceStatus"] == "UPDATE_FAILED"]
    assert "MinInstancesInService" in reasons[0], f"group failure reason {reasons[0]!r}"
    assert stack_outputs(cf, stack_id) == first, "the rolled-back stack changed its outputs"
    kept = until(lambda: _members(asg, stack), lambda m: [s for *_, s in m] == ["InService"],
                 timeout_s=_budget(ctx, 300.0))
    assert kept == members, f"after the rollback the group holds {kept!r}, before {members!r}"
    assert _state(ec2, old_id) == "running", "the kept instance is not running"

    # Control: the legal neighbour, MinInstancesInService 0, rolls the same rename through.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(stack, zone, "LaunchSecond", 0))
    status = wait_stack(cf, stack_id, timeout_s=_budget(ctx, 900.0))
    assert status == "UPDATE_COMPLETE", f"control update ended {status!r}"
    second = stack_outputs(cf, stack_id)
    members = until(lambda: _members(asg, stack), lambda m: [s for *_, s in m] == ["InService"],
                    timeout_s=_budget(ctx, 300.0))
    new_id = members[0][0]
    assert new_id != old_id, f"the control update kept the first instance: {members!r}"
    assert members == [(new_id, second["TemplateId"], "InService")], f"group members {members!r}"
    old_state = until(lambda: _state(ec2, old_id), lambda s: s == "terminated",
                      timeout_s=_budget(ctx, 300.0))
    assert old_state == "terminated", f"replaced instance is {old_state!r}"

    delete_stack(cf, stack_id)
    state = until(lambda: _state(ec2, new_id), lambda s: s == "terminated")
    assert state == "terminated", f"instance after stack delete is {state!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
