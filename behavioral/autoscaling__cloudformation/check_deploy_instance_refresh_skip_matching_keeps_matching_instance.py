"""deploy-instance-refresh-skip-matching-keeps-matching-instance."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-instance-refresh-skip-matching-keeps-matching-instance"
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


# ---- Check-specific ----

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
_INSTANCE_TYPE = "t4g.nano"


def _template(vpc_id, subnet_ids, group, revision, desired, preferences):
    """A group on its own launch template, which CloudFormation refreshes when the template moves."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"ImageId": {
            "Type": "AWS::SSM::Parameter::Value<AWS::EC2::Image::Id>", "Default": _AMI_PARAM,
        }},
        "Resources": {
            "NoIngress": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
                "GroupDescription": "sim2real refresh group, no inbound rule",
                "VpcId": vpc_id,
            }},
            "Template": {"Type": "AWS::EC2::LaunchTemplate", "Properties": {
                "LaunchTemplateData": {
                    "ImageId": {"Ref": "ImageId"},
                    "InstanceType": _INSTANCE_TYPE,
                    "MetadataOptions": {"HttpTokens": "required"},
                    "NetworkInterfaces": [{
                        "DeviceIndex": 0, "AssociatePublicIpAddress": False,
                        "Groups": [{"Ref": "NoIngress"}],
                    }],
                    "TagSpecifications": [{"ResourceType": "instance", "Tags": [
                        {"Key": "sim2real", "Value": group},
                        {"Key": "sim2real-revision", "Value": revision},
                    ]}, {"ResourceType": "volume", "Tags": [
                        {"Key": "sim2real", "Value": group},
                    ]}],
                },
            }},
            "Group": {
                "Type": "AWS::AutoScaling::AutoScalingGroup",
                "Properties": {
                    "AutoScalingGroupName": group,
                    "MinSize": "0", "MaxSize": "2", "DesiredCapacity": str(desired),
                    "VPCZoneIdentifier": list(subnet_ids),
                    "LaunchTemplate": {
                        "LaunchTemplateId": {"Ref": "Template"},
                        "Version": {"Fn::GetAtt": ["Template", "LatestVersionNumber"]},
                    },
                },
                "UpdatePolicy": {"AutoScalingInstanceRefresh": {
                    "Strategy": "Rolling", "Preferences": preferences,
                }},
            },
        },
    })


def _refreshes(asg, group):
    """Every instance refresh of ``group``, following NextToken (the operation has no paginator)."""
    found, token = [], None
    while True:
        page = asg.describe_instance_refreshes(
            AutoScalingGroupName=group, **({"NextToken": token} if token else {}))
        found.extend(page["InstanceRefreshes"])
        token = page.get("NextToken")
        if not token:
            return found


def _latest(refreshes):
    """The most recently started refresh."""
    assert refreshes, "the group has no instance refresh"
    return max(refreshes, key=lambda r: r["StartTime"])


def _groups(asg, group):
    return paginate(asg, "describe_auto_scaling_groups", "AutoScalingGroups",
                    AutoScalingGroupNames=[group])


def _deploy(ctx, cf, name, template):
    stack_id = create_stack(ctx, cf, name, template)
    assert re.fullmatch(
        rf"arn:[^:]+:cloudformation:{re.escape(ctx.region)}:{ctx.account}:stack/"
        rf"{re.escape(name)}/[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}",
        stack_id,
    ), f"CreateStack returned a StackId not shaped as this stack's ARN: {stack_id!r}"
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    return stack_id


def _update(cf, stack_id, template, timeout_s=600.0):
    cf.update_stack(StackName=stack_id, TemplateBody=template)
    return wait_stack(cf, stack_id, timeout_s=timeout_s)


def _delete_and_prove_gone(cf, asg, stack_id, group):
    delete_stack(cf, stack_id)
    left = until(lambda: _groups(asg, group), lambda g: g == [])
    assert left == [], f"group {group!r} still described after the stack delete: {left!r}"


def _subnets_offering(ec2, net, count):
    """``count`` shared subnets whose zones offer the instance type, in zone order."""
    offered = {o["Location"] for o in paginate(
        ec2, "describe_instance_type_offerings", "InstanceTypeOfferings",
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}])}
    usable = [net.subnets[z] for z in net.availability_zones if z in offered]
    assert len(usable) >= count, (
        f"{len(usable)} zone(s) of {net.availability_zones!r} offer {_INSTANCE_TYPE}, need {count}"
    )
    return usable[:count]


def _in_service(asg, group, count):
    """Poll until the group holds exactly ``count`` InService instances; return them, ids checked."""
    def read():
        groups = _groups(asg, group)
        assert len(groups) == 1, f"group {group!r} described {len(groups)} time(s)"
        return groups[0]["Instances"]

    instances = until(read, lambda xs: len(xs) == count
                      and all(i["LifecycleState"] == "InService" for i in xs), timeout_s=420.0)
    ids = [i["InstanceId"] for i in instances]
    assert all(re.fullmatch(r"i-[0-9a-f]{8}(?:[0-9a-f]{9})?", x) for x in ids), (
        f"InService instance ids not shaped as EC2 instance ids: {ids!r}"
    )
    return instances


_ACTIVITY = re.compile(r"^(?P<verb>Launching a new EC2 instance|Terminating EC2 instance): "
                       r"(?P<instance>i-[0-9a-f]+)")


def _activities(asg, group):
    """``{(verb, instance id): activity}`` for each launch and termination of the group."""
    found = {}
    for a in paginate(asg, "describe_scaling_activities", "Activities",
                      AutoScalingGroupName=group):
        m = _ACTIVITY.match(a["Description"])
        if m:
            found[(m["verb"], m["instance"])] = a
    return found


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """A CloudFormation instance refresh with SkipMatching keeps an instance that matches.

    Adding a subnet refreshes the group without replacing its instance, while a later launch
    template change under the same policy does replace it.
    """
    cf = ctx.client("cloudformation")
    asg = ctx.client("autoscaling")
    net = ctx.network()
    first, second = _subnets_offering(ctx.client("ec2"), net, 2)
    group = ctx.unique_name("sim2real-xsvc-irskp-")
    prefs = {"MinHealthyPercentage": 100, "MaxHealthyPercentage": 200, "InstanceWarmup": 0,
             "SkipMatching": True}

    stack_id = _deploy(ctx, cf, group, _template(net.vpc_id, [first], group, "1", 1, prefs))
    kept = _in_service(asg, group, 1)[0]

    status = _update(cf, stack_id, _template(net.vpc_id, [first, second], group, "1", 1, prefs),
                     timeout_s=900.0)
    assert status == "UPDATE_COMPLETE", (
        f"subnet update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    refreshes = _refreshes(asg, group)
    got = [(r["Status"], r["Preferences"].get("SkipMatching")) for r in refreshes]
    assert got == [("Successful", True)], f"refreshes after the subnet update: {got!r}"
    zones = sorted(_groups(asg, group)[0]["VPCZoneIdentifier"].split(","))
    assert zones == sorted([first, second]), f"group subnets {zones!r}"
    still = _in_service(asg, group, 1)[0]
    assert still["InstanceId"] == kept["InstanceId"], (
        f"matching instance {kept['InstanceId']!r} replaced by {still['InstanceId']!r}"
    )
    stops = [k for k in _activities(asg, group) if k[0] == "Terminating EC2 instance"]
    assert stops == [], f"the skip-matching refresh terminated {stops!r}"

    # Same policy, new launch template version: the instance no longer matches and is replaced.
    status = _update(cf, stack_id, _template(net.vpc_id, [first, second], group, "2", 1, prefs),
                     timeout_s=900.0)
    assert status == "UPDATE_COMPLETE", f"template update ended {status!r}"
    refreshes = _refreshes(asg, group)
    assert len(refreshes) == 2, f"expected one refresh per update: {refreshes!r}"
    assert _latest(refreshes)["Status"] == "Successful", f"second refresh {refreshes!r}"
    new = _in_service(asg, group, 1)[0]
    assert new["InstanceId"] != kept["InstanceId"], (
        f"non-matching instance {kept['InstanceId']!r} was kept"
    )
    stops = [k for k in _activities(asg, group) if k[0] == "Terminating EC2 instance"]
    assert stops == [("Terminating EC2 instance", kept["InstanceId"])], f"terminations {stops!r}"

    _delete_and_prove_gone(cf, asg, stack_id, group)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
