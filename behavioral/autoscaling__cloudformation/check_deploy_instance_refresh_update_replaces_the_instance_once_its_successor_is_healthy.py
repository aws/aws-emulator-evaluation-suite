"""deploy-instance-refresh-update-replaces-the-instance-once-its-successor-is-healthy."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-instance-refresh-update-replaces-the-instance-once-its-successor-is-healthy"
GROUP = "deploy"
SERVICES = ["autoscaling", "cloudformation"]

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
    stack_id = created["StackId"]
    shape = (rf"arn:[^:]+:cloudformation:{re.escape(ctx.region)}:{ctx.account}:"
             rf"stack/{re.escape(name)}/[0-9a-f-]{{36}}")
    assert re.fullmatch(shape, stack_id), f"CreateStack returned StackId {stack_id!r}"
    return stack_id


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


_IMAGE_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_INSTANCE_TYPE = "t3.micro"


def _zone(ec2):
    """An available zone of the Region that offers the instance type the groups launch."""
    offered = {o["Location"] for o in paginate(
        ec2, "describe_instance_type_offerings", "InstanceTypeOfferings",
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}])}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_INSTANCE_TYPE}; offered in {sorted(offered)!r}"
    return zones[0]


def _group(autoscaling, name):
    """The DescribeAutoScalingGroups entry for ``name``, or None once the group is gone."""
    groups = paginate(autoscaling, "describe_auto_scaling_groups", "AutoScalingGroups",
                      AutoScalingGroupNames=[name])
    assert len(groups) <= 1, f"{len(groups)} groups answer to one name"
    return groups[0] if groups else None


def _template(group_name, template_name, revision):
    """One-instance group in its own subnet, refreshed by Auto Scaling when its launch template moves."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {
            "Image": {"Type": "AWS::SSM::Parameter::Value<AWS::EC2::Image::Id>",
                      "Default": _IMAGE_PARAMETER},
            "Zone": {"Type": "String"},
        },
        "Resources": {
            "Network": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.61.0.0/16"}},
            "Subnet": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Network"}, "CidrBlock": "10.61.4.0/24",
                "AvailabilityZone": {"Ref": "Zone"}}},
            "Template": {"Type": "AWS::EC2::LaunchTemplate", "Properties": {
                "LaunchTemplateName": template_name,
                "LaunchTemplateData": {
                    "ImageId": {"Ref": "Image"}, "InstanceType": _INSTANCE_TYPE,
                    "MetadataOptions": {"HttpTokens": "required"},
                    "TagSpecifications": [
                        {"ResourceType": "instance", "Tags": [
                            {"Key": "sim2real", "Value": group_name},
                            {"Key": "revision", "Value": str(revision)}]},
                        {"ResourceType": "volume", "Tags": [
                            {"Key": "sim2real", "Value": group_name}]},
                    ],
                }}},
            "Group": {
                "Type": "AWS::AutoScaling::AutoScalingGroup",
                "Properties": {
                    "AutoScalingGroupName": group_name,
                    "LaunchTemplate": {
                        "LaunchTemplateId": {"Ref": "Template"},
                        "Version": {"Fn::GetAtt": ["Template", "LatestVersionNumber"]}},
                    "MinSize": "1", "MaxSize": "2", "DesiredCapacity": "1",
                    "HealthCheckType": "EC2",
                    "VPCZoneIdentifier": [{"Ref": "Subnet"}],
                },
                "UpdatePolicy": {"AutoScalingInstanceRefresh": {
                    "Strategy": "Rolling",
                    "Preferences": {"MinHealthyPercentage": 100, "MaxHealthyPercentage": 200,
                                    "InstanceWarmup": _WARMUP_S},
                }},
            },
        },
        "Outputs": {"Version": {"Value": {"Fn::GetAtt": ["Template", "LatestVersionNumber"]}}},
    })


# The refresh holds the original for this long after its successor is InService, so a read
# every 2 s finds both serving.
_WARMUP_S = 60
_INSTANCE_ID = re.compile(r"i-[0-9a-f]{8,17}")


def _in_service(group):
    """``{instance id: launch template version}`` of the group's InService, Healthy instances."""
    found = {i["InstanceId"]: i["LaunchTemplate"]["Version"] for i in group["Instances"]
             if i["LifecycleState"] == "InService" and i["HealthStatus"] == "Healthy"}
    assert all(_INSTANCE_ID.fullmatch(i) for i in found), f"instance ids shaped {found!r}"
    return found


def _refreshes(autoscaling, name):
    """Every DescribeInstanceRefreshes entry of the group, following NextToken."""
    found, token = [], None
    while True:
        page = autoscaling.describe_instance_refreshes(
            AutoScalingGroupName=name, **({"NextToken": token} if token else {}))
        found.extend(page["InstanceRefreshes"])
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """An AutoScalingInstanceRefresh update moves the group to the new launch template version.

    The original instance serves until its successor is InService and Healthy, one refresh ends
    Successful, and the group's only instance is then a new one on that version.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-attribute-updatepolicy.html
    """
    cf = ctx.client("cloudformation")
    autoscaling = ctx.client("autoscaling")
    zone = _zone(ctx.client("ec2"))
    stack = ctx.unique_name("sim2real-xsvc-irhc-")
    group_name = ctx.unique_name("sim2real-xsvc-irhc-asg-")
    template_name = ctx.unique_name("sim2real-xsvc-irhc-lt-")
    params = [{"ParameterKey": "Zone", "ParameterValue": zone}]

    stack_id = create_stack(ctx, cf, stack, _template(group_name, template_name, 1),
                            Parameters=params)
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}")
    first_version = stack_outputs(cf, stack_id)["Version"]

    # The group launches its instance after the stack completes; wait for it to pass the check.
    before = until(lambda: _in_service(_group(autoscaling, group_name)), bool, timeout_s=480.0)
    assert list(before.values()) == [first_version], (
        f"before the update the group runs {before!r}, expected one on {first_version!r}")

    cf.update_stack(StackName=stack_id, TemplateBody=_template(group_name, template_name, 2),
                    Parameters=params)
    # MinHealthyPercentage 100: the original stays InService until its successor is InService
    # and Healthy, so every read during the refresh finds one serving instance or more, and the
    # warmup leaves reads that find the original beside its successor.
    gaps, overlaps = [], []
    deadline = time.monotonic() + 1200.0
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        serving = _in_service(_group(autoscaling, group_name))
        if not serving:
            gaps.append((status, serving))
        if set(before) <= set(serving) and len(serving) > len(before):
            overlaps.append(serving)
        if status in _TERMINAL:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after 1200s")
        time.sleep(2)
    assert gaps == [], (
        f"during the refresh the group served without a healthy instance: {gaps!r}")
    assert overlaps, (
        f"no read during the refresh found the original {sorted(before)!r} InService and Healthy "
        f"beside a successor")
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}")
    second_version = stack_outputs(cf, stack_id)["Version"]
    assert second_version != first_version, (
        f"the launch template stayed on version {first_version!r}")
    successors = {v for seen in overlaps for i, v in seen.items() if i not in before}
    assert successors == {second_version}, (
        f"the instances serving beside the original ran versions {sorted(successors)!r}, "
        f"expected {second_version!r}")

    refreshes = _refreshes(autoscaling, group_name)
    assert [r["Status"] for r in refreshes] == ["Successful"], (
        f"instance refreshes of the group: {[(r['Status'], r.get('StatusReason')) for r in refreshes]!r}")

    def settled(group):
        return group["Instances"] and all(
            i["InstanceId"] not in before and i["LifecycleState"] == "InService"
            for i in group["Instances"])

    group = until(lambda: _group(autoscaling, group_name), settled, timeout_s=300.0)
    after = _in_service(group)
    assert list(after.values()) == [second_version], (
        f"after the refresh the group runs {after!r}, expected one new instance on "
        f"{second_version!r}")
    assert not set(after) & set(before), f"the original instance {sorted(before)!r} remained"

    delete_stack(cf, stack_id)
    until(lambda: _group(autoscaling, group_name), lambda g: g is None, timeout_s=120.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
