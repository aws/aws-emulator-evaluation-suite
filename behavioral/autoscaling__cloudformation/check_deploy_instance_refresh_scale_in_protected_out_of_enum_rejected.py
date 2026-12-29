"""deploy-instance-refresh-scale-in-protected-out-of-enum-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-instance-refresh-scale-in-protected-out-of-enum-rejected"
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
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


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


_ENUM_REFUSAL = re.compile(
    r"1 validation error detected: Value '(?P<value>[^']*)' at '(?P<path>[A-Za-z.]+)' "
    r"failed to satisfy constraint: Member must satisfy enum value set: \[(?P<values>[^\]]*)\]"
    r"(?: \(Service: AutoScaling, Status Code: 400, Request ID: [0-9a-f-]+\)"
    r"(?: \(SDK Attempt Count: [0-9]+\))?)?"
)


def _refusal(events, logical_id):
    """``(HandlerErrorCode, echoed value, field path, sorted allowed values)`` of the one
    UPDATE_FAILED row; the handler message must be the whole enum-constraint refusal."""
    reasons = [e.get("ResourceStatusReason") for e in events
               if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == "UPDATE_FAILED"]
    assert len(reasons) == 1, f"expected one UPDATE_FAILED row for {logical_id}, got {reasons!r}"
    handler = _HANDLER_REASON.match(reasons[0] or "")
    assert handler is not None, f"not a resource-handler failure reason: {reasons[0]!r}"
    enum = _ENUM_REFUSAL.fullmatch(handler["message"])
    assert enum is not None, f"not an enum constraint refusal: {handler['message']!r}"
    return (handler["code"], enum["value"], enum["path"],
            sorted(v.strip() for v in enum["values"].split(",")))


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An instance refresh policy whose ScaleInProtectedInstances is outside its enum fails the stack update.

    AutoScaling refuses the value and the rollback refresh carries the prior preferences, while
    the same update with 'Refresh' runs a refresh that records 'Refresh'.
    """
    cf = ctx.client("cloudformation")
    asg = ctx.client("autoscaling")
    net = ctx.network()
    subnets = net.subnet_ids[:1]
    group = ctx.unique_name("sim2real-xsvc-irsip-")
    base = {"MinHealthyPercentage": 100, "InstanceWarmup": 0}

    stack_id = _deploy(ctx, cf, group, _template(net.vpc_id, subnets, group, "1", 0, base))
    assert _refreshes(asg, group) == [], "a newly created group already lists an instance refresh"

    status = _update(cf, stack_id, _template(net.vpc_id, subnets, group, "2", 0,
                                             dict(base, ScaleInProtectedInstances='Refreshed')))
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"out-of-enum update ended {status!r}"
    # CloudFormation hands the out-of-enum value to AutoScaling as null, so the refusal echoes
    # 'null' rather than 'Refreshed'; the allowed set is the model's whole ScaleInProtectedInstances enum.
    got = _refusal(stack_events(cf, stack_id), "Group")
    want = ("InvalidRequest", "null", "preferences.scaleInProtectedInstances",
            sorted(["Refresh", "Ignore", "Wait"]))
    assert got == want, f"refusal (code, value, path, allowed) {got!r}, expected {want!r}"

    # The rollback restores the prior launch template through a refresh of its own, under the
    # prior policy: no refresh ever ran with the refused value.
    after_rollback = _refreshes(asg, group)
    seen = [(r["Status"], r["Preferences"].get("ScaleInProtectedInstances")) for r in after_rollback]
    assert seen == [("Successful", "Wait")], f"refreshes after the rollback: {seen!r}"

    status = _update(cf, stack_id, _template(net.vpc_id, subnets, group, "2", 0,
                                             dict(base, ScaleInProtectedInstances='Refresh')))
    assert status == "UPDATE_COMPLETE", (
        f"control update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    refreshes = _refreshes(asg, group)
    assert len(refreshes) == 2, f"expected the rollback's and the control's refresh: {refreshes!r}"
    control = _latest(refreshes)
    got = (control["Status"], control["Preferences"].get("ScaleInProtectedInstances"))
    assert got == ("Successful", 'Refresh'), f"control refresh reads {got!r}"

    _delete_and_prove_gone(cf, asg, stack_id, group)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
