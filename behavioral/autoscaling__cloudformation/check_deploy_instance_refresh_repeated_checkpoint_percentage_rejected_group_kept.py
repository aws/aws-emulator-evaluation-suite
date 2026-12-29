"""deploy-instance-refresh-repeated-checkpoint-percentage-rejected-group-kept."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-instance-refresh-repeated-checkpoint-percentage-rejected-group-kept"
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


def _template(group_name, template_name, revision, checkpoints):
    """An empty group whose instance-refresh update policy pauses at ``checkpoints``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {
            "Image": {"Type": "AWS::SSM::Parameter::Value<AWS::EC2::Image::Id>",
                      "Default": _IMAGE_PARAMETER},
            "Zone": {"Type": "String"},
        },
        "Resources": {
            "Network": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.63.0.0/16"}},
            "Subnet": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Network"}, "CidrBlock": "10.63.2.0/24",
                "AvailabilityZone": {"Ref": "Zone"}}},
            "Template": {"Type": "AWS::EC2::LaunchTemplate", "Properties": {
                "LaunchTemplateName": template_name,
                "LaunchTemplateData": {
                    "ImageId": {"Ref": "Image"}, "InstanceType": _INSTANCE_TYPE,
                    "TagSpecifications": [{"ResourceType": "instance", "Tags": [
                        {"Key": "sim2real", "Value": group_name},
                        {"Key": "release", "Value": f"r{revision}"}]}],
                }}},
            "Group": {
                "Type": "AWS::AutoScaling::AutoScalingGroup",
                "Properties": {
                    "AutoScalingGroupName": group_name,
                    "LaunchTemplate": {
                        "LaunchTemplateId": {"Ref": "Template"},
                        "Version": {"Fn::GetAtt": ["Template", "LatestVersionNumber"]}},
                    "MinSize": "0", "MaxSize": "1", "DesiredCapacity": "0",
                    "VPCZoneIdentifier": [{"Ref": "Subnet"}],
                },
                "UpdatePolicy": {"AutoScalingInstanceRefresh": {
                    "Strategy": "Rolling",
                    "Preferences": {"CheckpointPercentages": checkpoints, "CheckpointDelay": 0},
                }},
            },
        },
    })


def _version(autoscaling, name):
    """The launch template version the group launches from."""
    return _group(autoscaling, name)["LaunchTemplate"]["Version"]


_REPEATED = [50, 50, 100]
_REFUSAL = ("ValidationError",
            "Checkpoint percentages must be sorted in ascending order with no duplicates.")


def _refusal(autoscaling, name):
    """``(code, message)`` of the refusal of StartInstanceRefresh with the repeated checkpoints."""
    try:
        autoscaling.start_instance_refresh(
            AutoScalingGroupName=name,
            Preferences={"CheckpointPercentages": _REPEATED, "CheckpointDelay": 0})
    except autoscaling.exceptions.ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"StartInstanceRefresh accepted CheckpointPercentages {_REPEATED!r}")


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


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An instance-refresh update whose CheckpointPercentages repeat a value fails and rolls back.

    The group's failure carries the refusal StartInstanceRefresh gives the same checkpoints, the
    group keeps its launch template version, and the update with distinct checkpoints succeeds.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-attribute-updatepolicy.html
    """
    cf = ctx.client("cloudformation")
    autoscaling = ctx.client("autoscaling")
    zone = _zone(ctx.client("ec2"))
    stack = ctx.unique_name("sim2real-xsvc-irck-")
    group_name = ctx.unique_name("sim2real-xsvc-irck-asg-")
    template_name = ctx.unique_name("sim2real-xsvc-irck-lt-")
    params = [{"ParameterKey": "Zone", "ParameterValue": zone}]

    stack_id = create_stack(ctx, cf, stack, _template(group_name, template_name, 1, [50, 100]),
                            Parameters=params)
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}")
    original = _version(autoscaling, group_name)
    # Auto Scaling's own answer to the repeated checkpoints, outside the stack.
    refusal = _refusal(autoscaling, group_name)
    assert refusal == _REFUSAL, f"StartInstanceRefresh answered {refusal!r}, expected {_REFUSAL!r}"

    cf.update_stack(StackName=stack_id, Parameters=params,
                    TemplateBody=_template(group_name, template_name, 2, _REPEATED))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    events = stack_events(cf, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"the repeated checkpoint update ended {status!r}: {decisive_rows(events)!r}")
    starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
              and e["ResourceStatus"] == "UPDATE_IN_PROGRESS"]
    assert starts, f"no update row for the stack: {decisive_rows(events)!r}"
    reasons = [e.get("ResourceStatusReason") or "" for e in events[starts[-1]:]
               if e["LogicalResourceId"] == "Group" and e["ResourceStatus"] == "UPDATE_FAILED"]
    assert reasons, f"the group's rows: {decisive_rows(events, 'Group')!r}"
    # The group's failure carries Auto Scaling's refusal of the refresh as an invalid request.
    carried = f"{_REFUSAL[1]} (Service: AutoScaling, Status Code: 400,"
    assert carried in reasons[0] and reasons[0].endswith("HandlerErrorCode: InvalidRequest)"), (
        f"the group's update failed with {reasons[0]!r}, expected Auto Scaling's {carried!r}")
    kept = until(lambda: _version(autoscaling, group_name), lambda v: v == original,
                 timeout_s=60.0)
    assert kept == original, f"after the rollback the group launches {kept!r}, not {original!r}"
    refreshes = _refreshes(autoscaling, group_name)
    repeated = [r for r in refreshes
                if r.get("Preferences", {}).get("CheckpointPercentages") == _REPEATED]
    assert repeated == [], f"a refresh ran with the repeated checkpoints: {repeated!r}"

    # The identical update with each checkpoint once is accepted.
    cf.update_stack(StackName=stack_id, Parameters=params,
                    TemplateBody=_template(group_name, template_name, 2, [50, 100]))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "UPDATE_COMPLETE", (
        f"the distinct checkpoint update ended {status!r}: "
        f"{decisive_rows(stack_events(cf, stack_id))!r}")
    moved = until(lambda: _version(autoscaling, group_name), lambda v: v != original,
                  timeout_s=60.0)
    assert moved != original, f"the group still launches version {moved!r}"

    delete_stack(cf, stack_id)
    until(lambda: _group(autoscaling, group_name), lambda g: g is None, timeout_s=120.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
