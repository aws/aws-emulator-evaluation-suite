"""deploy-asg-rolling-update-placement-group-removal-replaces-instance-outside-the-group."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-asg-rolling-update-placement-group-removal-replaces-instance-outside-the-group"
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
_TYPE = "t3.micro"


def _zone(ec2):
    """An available zone of the Region that offers the instance type."""
    offered = {o["Location"] for o in paginate(
        ec2, "describe_instance_type_offerings", "InstanceTypeOfferings",
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(Filters=[
        {"Name": "state", "Values": ["available"]},
        {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"
    return usable[0]


def _template(stack, zone, name, placed):
    """A one-instance group under a rolling update policy, in a spread placement group or not."""
    tags_ = [{"Key": "sim2real", "Value": stack}]
    props = {
        "AutoScalingGroupName": name,
        "MinSize": "1", "MaxSize": "2", "DesiredCapacity": "1",
        "HealthCheckGracePeriod": 0,
        "VPCZoneIdentifier": [{"Ref": "Subnet"}],
        "LaunchTemplate": {"LaunchTemplateId": {"Ref": "Template"},
                           "Version": {"Fn::GetAtt": ["Template", "LatestVersionNumber"]}},
    }
    if placed:
        props["PlacementGroup"] = {"Ref": "Spread"}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Vpc": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.82.0.0/16"}},
            "Subnet": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Vpc"}, "CidrBlock": "10.82.1.0/24", "AvailabilityZone": zone}},
            "Spread": {"Type": "AWS::EC2::PlacementGroup", "Properties": {"Strategy": "spread"}},
            "Template": {"Type": "AWS::EC2::LaunchTemplate", "Properties": {"LaunchTemplateData": {
                "ImageId": _AMI, "InstanceType": _TYPE,
                "TagSpecifications": [{"ResourceType": "instance", "Tags": tags_},
                                      {"ResourceType": "volume", "Tags": tags_}]}}},
            "Group": {"Type": "AWS::AutoScaling::AutoScalingGroup", "Properties": props,
                      "UpdatePolicy": {"AutoScalingRollingUpdate": {
                          "MaxBatchSize": 1, "MinInstancesInService": 0}}},
        },
        "Outputs": {"Spread": {"Value": {"Ref": "Spread"}}},
    })


def _group(asg, name):
    groups = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(groups) == 1, f"group {name} listed {len(groups)} times"
    return groups[0]


def _in_service(asg, name):
    return sorted(i["InstanceId"] for i in _group(asg, name)["Instances"]
                  if i["LifecycleState"] == "InService")


def _placement_group(ec2, instance_id):
    found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    instances = [i for r in found for i in r["Instances"]]
    assert len(instances) == 1, f"instance read returned {len(instances)} instances"
    return instances[0]["Placement"].get("GroupName", "")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """Dropping PlacementGroup under AutoScalingRollingUpdate rolls the group's instances.

    The group loses its placement group and its instance is replaced by one launched outside it.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-attribute-updatepolicy.html
    """
    cf = ctx.client("cloudformation")
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-xsvc-pgroll-")
    name = ctx.unique_name("sim2real-xsvc-pgroll-g-")
    zone = _zone(ec2)

    stack_id = create_stack(ctx, cf, stack, _template(stack, zone, name, True))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    outs = cf.describe_stacks(StackName=stack_id)["Stacks"][0].get("Outputs", [])
    spread = {o["OutputKey"]: o["OutputValue"] for o in outs}["Spread"]
    listed = ec2.describe_placement_groups(GroupNames=[spread])["PlacementGroups"]
    assert [(p["GroupName"], p["Strategy"]) for p in listed] == [(spread, "spread")], (
        f"placement group read {listed!r}"
    )
    assert _group(asg, name).get("PlacementGroup") == spread, "group is not in the spread group"
    old = until(lambda: _in_service(asg, name), lambda ids: len(ids) == 1, timeout_s=300.0)[0]
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", old), f"first instance id {old!r} is not an EC2 id"
    assert _placement_group(ec2, old) == spread, "the first instance launched outside the group"

    cf.update_stack(StackName=stack_id, TemplateBody=_template(stack, zone, name, False))
    status = wait_stack(cf, stack_id, timeout_s=1500.0)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    group = until(lambda: _group(asg, name), lambda g: "PlacementGroup" not in g)
    assert "PlacementGroup" not in group, f"group still names {group.get('PlacementGroup')!r}"
    now = until(lambda: _in_service(asg, name),
                lambda ids: len(ids) == 1 and ids[0] != old, timeout_s=300.0)
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", now[0]), f"replacement id {now[0]!r} is not an EC2 id"
    placed = _placement_group(ec2, now[0])
    assert placed == "", f"replacement instance launched into placement group {placed!r}"
    gone = until(lambda: ec2.describe_instances(InstanceIds=[old])["Reservations"],
                 lambda rs: [i["State"]["Name"] for r in rs for i in r["Instances"]]
                 == ["terminated"], timeout_s=300.0)
    assert len(gone) == 1, f"old instance read {gone!r}"

    delete_stack(cf, stack_id)
    left = until(lambda: asg.describe_auto_scaling_groups(
        AutoScalingGroupNames=[name])["AutoScalingGroups"], lambda g: g == [], timeout_s=120.0)
    assert left == [], f"group {name} still listed after the stack delete: {left!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
