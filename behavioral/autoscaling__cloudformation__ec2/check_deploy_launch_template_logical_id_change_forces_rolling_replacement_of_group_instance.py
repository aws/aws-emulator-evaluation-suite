"""deploy-launch-template-logical-id-change-forces-rolling-replacement-of-group-instance."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-launch-template-logical-id-change-forces-rolling-replacement-of-group-instance"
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


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with _refusal; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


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


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_AMI_REF = "{{resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64}}"
_TYPE = "t3.micro"


def _template(stack, zone, launch_id):
    """One-instance group whose launch template's logical id is ``launch_id``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Network": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.73.0.0/24"}},
            "Subnet": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Network"}, "CidrBlock": "10.73.0.0/26", "AvailabilityZone": zone,
            }},
            launch_id: {"Type": "AWS::EC2::LaunchTemplate", "Properties": {
                "LaunchTemplateName": f"{stack}-{launch_id.lower()}",
                "LaunchTemplateData": {"ImageId": _AMI_REF, "InstanceType": _TYPE},
            }},
            "Group": {
                "Type": "AWS::AutoScaling::AutoScalingGroup",
                "UpdatePolicy": {"AutoScalingRollingUpdate": {
                    "MinInstancesInService": 1, "MaxBatchSize": 1, "PauseTime": "PT0S",
                }},
                "Properties": {
                    "AutoScalingGroupName": stack,
                    "MinSize": "1", "MaxSize": "2", "DesiredCapacity": "1",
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


def _instance(ec2, instance_id):
    """(state, root volume id) of the instance."""
    inst = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    root = [m["Ebs"]["VolumeId"] for m in inst.get("BlockDeviceMappings", [])
            if m["DeviceName"] == inst["RootDeviceName"]]
    return inst["State"]["Name"], root


def _budget(ctx, own_s):
    left = ctx.time_left()
    return own_s if left is None else max(5.0, min(own_s, left - 180.0))


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """Renaming the launch template's logical id forces a rolling update that replaces the group's
    instance: a new instance runs from the new template while the old one and its root volume go.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-attribute-updatepolicy.html
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    stack = ctx.unique_name("sim2real-xsvc-cfnroll-")
    zone = _zone_for(ec2, _TYPE)

    stack_id = create_stack(ctx, cf, stack, _template(stack, zone, "LaunchFirst"))
    status = wait_stack(cf, stack_id, timeout_s=_budget(ctx, 600.0))
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    first = stack_outputs(cf, stack_id)
    assert first["GroupName"] == stack, f"group Ref {first['GroupName']!r}, expected {stack!r}"
    members = until(lambda: _members(asg, stack), lambda m: [s for *_, s in m] == ["InService"],
                    timeout_s=_budget(ctx, 300.0))
    old_id = members[0][0]
    assert members == [(old_id, first["TemplateId"], "InService")], f"group members {members!r}"
    old_state, old_root = _instance(ec2, old_id)
    assert (old_state, len(old_root)) == ("running", 1), f"first instance {old_state!r} {old_root!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_template(stack, zone, "LaunchSecond"))
    status = wait_stack(cf, stack_id, timeout_s=_budget(ctx, 900.0))
    assert status == "UPDATE_COMPLETE", f"rolling update ended {status!r}"
    second = stack_outputs(cf, stack_id)
    assert second["GroupName"] == stack and second["TemplateId"] != first["TemplateId"], (
        f"outputs after the logical id change {second!r}, before {first!r}"
    )
    members = until(lambda: _members(asg, stack), lambda m: [s for *_, s in m] == ["InService"],
                    timeout_s=_budget(ctx, 300.0))
    new_id = members[0][0]
    assert new_id != old_id, f"the group still runs the first instance: {members!r}"
    assert members == [(new_id, second["TemplateId"], "InService")], f"group members {members!r}"
    assert _instance(ec2, new_id)[0] == "running", "the replacement instance is not running"

    # The old instance is terminated and its root volume deleted with it.
    old_state = until(lambda: _instance(ec2, old_id)[0], lambda s: s == "terminated",
                      timeout_s=_budget(ctx, 300.0))
    assert old_state == "terminated", f"replaced instance is {old_state!r}"
    volume = old_root[0]
    until_raises(lambda: ec2.describe_volumes(VolumeIds=[volume]), timeout_s=_budget(ctx, 180.0))
    want = ("InvalidVolume.NotFound", f"The volume '{volume}' does not exist.")
    got = _refusal(lambda: ec2.describe_volumes(VolumeIds=[volume]))
    assert got == want, f"the replaced instance's root volume answered {got!r}"
    # The renamed logical id removed the first launch template in the update's cleanup.
    old_lt = first["TemplateId"]
    until_raises(lambda: ec2.describe_launch_templates(LaunchTemplateIds=[old_lt]))
    want = ("InvalidLaunchTemplateId.NotFound",
            "At least one of the launch templates specified in the request does not exist.")
    got = _refusal(lambda: ec2.describe_launch_templates(LaunchTemplateIds=[old_lt]))
    assert got == want, f"the first launch template answered {got!r}"

    delete_stack(cf, stack_id)
    state = until(lambda: _instance(ec2, new_id)[0], lambda s: s == "terminated")
    assert state == "terminated", f"instance after stack delete is {state!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
