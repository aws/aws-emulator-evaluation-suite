"""deploy-rolling-update-completes-when-the-minimum-successful-share-signals-in-time."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-rolling-update-completes-when-the-minimum-successful-share-signals-in-time"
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


_PAUSE_S = 120


def _template(group_name, template_name, revision):
    """A two-instance group replaced in one batch that needs half its new instances to signal."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {
            "Image": {"Type": "AWS::SSM::Parameter::Value<AWS::EC2::Image::Id>",
                      "Default": _IMAGE_PARAMETER},
            "Zone": {"Type": "String"},
        },
        "Resources": {
            "Network": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.65.0.0/16"}},
            "Subnet": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Network"}, "CidrBlock": "10.65.10.0/24",
                "AvailabilityZone": {"Ref": "Zone"}}},
            "Template": {"Type": "AWS::EC2::LaunchTemplate", "Properties": {
                "LaunchTemplateName": template_name,
                "LaunchTemplateData": {
                    "ImageId": {"Ref": "Image"}, "InstanceType": _INSTANCE_TYPE,
                    "MetadataOptions": {"HttpTokens": "required"},
                    "TagSpecifications": [
                        {"ResourceType": "instance", "Tags": [
                            {"Key": "sim2real", "Value": group_name},
                            {"Key": "wave", "Value": f"w{revision}"}]},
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
                    "MinSize": "0", "MaxSize": "4", "DesiredCapacity": "2",
                    "VPCZoneIdentifier": [{"Ref": "Subnet"}],
                },
                "UpdatePolicy": {"AutoScalingRollingUpdate": {
                    "MaxBatchSize": 2, "MinInstancesInService": 0,
                    "MinSuccessfulInstancesPercent": 50, "WaitOnResourceSignals": True,
                    "PauseTime": f"PT{_PAUSE_S}S",
                }},
            },
        },
        "Outputs": {"Version": {"Value": {"Fn::GetAtt": ["Template", "LatestVersionNumber"]}}},
    })


_INSTANCE_ID = re.compile(r"i-[0-9a-f]{8,17}")


def _members(autoscaling, name):
    """``{instance id: (lifecycle state, launch template version)}`` of the group's instances."""
    group = _group(autoscaling, name)
    found = {i["InstanceId"]: (i["LifecycleState"], i["LaunchTemplate"]["Version"])
             for i in group["Instances"]}
    assert all(_INSTANCE_ID.fullmatch(i) for i in found), f"instance ids shaped {found!r}"
    return found


def _roll_back(ctx, cf, autoscaling, stack_id, name, known):
    """Signal SUCCESS for each instance outside ``known`` the rollback launches; return both."""
    signalled = set()
    deadline = time.monotonic() + min(1200.0, (ctx.time_left() or 1500.0) - 300.0)
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _TERMINAL:
            return status, signalled
        if status == "UPDATE_ROLLBACK_IN_PROGRESS":
            for instance_id in sorted(set(_members(autoscaling, name)) - known - signalled):
                cf.signal_resource(StackName=stack_id, LogicalResourceId="Group",
                                   UniqueId=instance_id, Status="SUCCESS")
                signalled.add(instance_id)
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} while rolling back")
        time.sleep(2)


# timing:real-time — workflow: 120 s https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-attribute-updatepolicy.html
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "plane:control",
      "timing:real-time")
def run(ctx) -> None:
    """A rolling update needing 50% of new instances to signal completes when one of two signals.

    The unsignalled instance's PauseTime runs out and the group ends on two new-version instances;
    a further update whose two replacements both signal FAILURE rolls back.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-attribute-updatepolicy.html
    """
    cf = ctx.client("cloudformation")
    autoscaling = ctx.client("autoscaling")
    zone = _zone(ctx.client("ec2"))
    stack = ctx.unique_name("sim2real-xsvc-rumsp-")
    group_name = ctx.unique_name("sim2real-xsvc-rumsp-asg-")
    template_name = ctx.unique_name("sim2real-xsvc-rumsp-lt-")
    params = [{"ParameterKey": "Zone", "ParameterValue": zone}]

    stack_id = create_stack(ctx, cf, stack, _template(group_name, template_name, 1),
                            Parameters=params)
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}")
    first_version = stack_outputs(cf, stack_id)["Version"]
    original = until(lambda: _members(autoscaling, group_name),
                     lambda m: len(m) == 2 and all(s == "InService" for s, _ in m.values()),
                     timeout_s=480.0)

    updated = time.monotonic()
    cf.update_stack(StackName=stack_id, TemplateBody=_template(group_name, template_name, 2),
                    Parameters=params)

    def replacements():
        return sorted(i for i, (_, v) in _members(autoscaling, group_name).items()
                      if i not in original and v != first_version)

    new = until(replacements, lambda ids: len(ids) == 2, timeout_s=600.0)
    # One of the two replacements signals; the other never does.
    cf.signal_resource(StackName=stack_id, LogicalResourceId="Group", UniqueId=new[0],
                       Status="SUCCESS")
    status = wait_stack(cf, stack_id, timeout_s=_PAUSE_S + 900.0)
    elapsed = time.monotonic() - updated
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}")
    # elapsed-bound: the batch waits its PauseTime for the signal that never comes, and that
    # wait cannot start before the update request.
    assert elapsed >= _PAUSE_S - 5, (
        f"the update completed {elapsed:.0f}s after it was requested, before the {_PAUSE_S}s "
        f"PauseTime of the unsignalled replacement ran out")
    second_version = stack_outputs(cf, stack_id)["Version"]
    members = until(lambda: _members(autoscaling, group_name),
                    lambda m: set(m) == set(new), timeout_s=300.0)
    assert members == {i: ("InService", second_version) for i in new}, (
        f"after the update the group holds {members!r}, expected both replacements InService "
        f"on {second_version!r}")

    # Control: with no replacement succeeding the share falls short of 50% and the update fails.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(group_name, template_name, 3),
                    Parameters=params)
    doomed = until(lambda: sorted(set(_members(autoscaling, group_name)) - set(new)),
                   lambda ids: len(ids) == 2, timeout_s=600.0)
    for instance_id in doomed:
        cf.signal_resource(StackName=stack_id, LogicalResourceId="Group", UniqueId=instance_id,
                           Status="FAILURE")
    status, relaunched = _roll_back(ctx, cf, autoscaling, stack_id, group_name,
                                    set(new) | set(doomed))
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"the update whose replacements signalled FAILURE ended {status!r}: "
        f"{decisive_rows(stack_events(cf, stack_id))!r}")
    restored = until(lambda: _members(autoscaling, group_name),
                     lambda m: not set(m) & set(doomed), timeout_s=300.0)
    assert len(restored) == 2 and all(s == "InService" for s, _ in restored.values()), (
        f"after the rollback the group holds {restored!r}, expected two InService instances "
        f"(signalled during the rollback: {sorted(relaunched)!r})")

    delete_stack(cf, stack_id)
    until(lambda: _group(autoscaling, group_name), lambda g: g is None, timeout_s=120.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
