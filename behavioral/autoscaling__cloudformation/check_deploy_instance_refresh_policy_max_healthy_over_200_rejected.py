"""deploy-instance-refresh-policy-max-healthy-over-200-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-instance-refresh-policy-max-healthy-over-200-rejected"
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


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


# ---- Check-specific: the template, then run(). ----

_AMI = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _doc(group, lt_name, instance_type, max_healthy):
    """A zero-instance group refreshed by the instance-refresh update policy on a template change."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"ImageId": {"Type": "AWS::SSM::Parameter::Value<AWS::EC2::Image::Id>",
                                   "Default": _AMI}},
        "Resources": {
            "RefreshVpc": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.85.0.0/16"}},
            "RefreshSubnet": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "RefreshVpc"}, "CidrBlock": "10.85.2.0/24",
                "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]}}},
            "RefreshLaunch": {"Type": "AWS::EC2::LaunchTemplate", "Properties": {
                "LaunchTemplateName": lt_name,
                "LaunchTemplateData": {"ImageId": {"Ref": "ImageId"},
                                       "InstanceType": instance_type}}},
            "RefreshGroup": {
                "Type": "AWS::AutoScaling::AutoScalingGroup",
                "UpdatePolicy": {"AutoScalingInstanceRefresh": {
                    "Strategy": "Rolling",
                    "Preferences": {"MinHealthyPercentage": 100,
                                    "MaxHealthyPercentage": max_healthy}}},
                "Properties": {
                    "AutoScalingGroupName": group,
                    "MinSize": "0", "MaxSize": "1", "DesiredCapacity": "0",
                    "VPCZoneIdentifier": [{"Ref": "RefreshSubnet"}],
                    "LaunchTemplate": {
                        "LaunchTemplateId": {"Ref": "RefreshLaunch"},
                        "Version": {"Fn::GetAtt": ["RefreshLaunch", "LatestVersionNumber"]}},
                }},
        },
        "Outputs": {"LaunchVersion": {
            "Value": {"Fn::GetAtt": ["RefreshLaunch", "LatestVersionNumber"]}}},
    })


# The refusal Auto Scaling returns for the policy's Preferences, as the group's handler reports it.
_REFUSED = (
    "1 validation error detected: Value '201' at 'preferences.maxHealthyPercentage' failed to "
    "satisfy constraint: Member must have value less than or equal to 200 "
    "(Service: AutoScaling, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    "InvalidRequest",
)


def _group_lt(asg, group):
    rows = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"]
    assert len(rows) == 1, f"expected one group by name, found {len(rows)}"
    return rows[0]["LaunchTemplate"]["Version"]


def _refreshes(asg, group):
    """Every instance refresh of the group, following NextToken (the call has no paginator)."""
    found, token = [], None
    while True:
        page = asg.describe_instance_refreshes(
            AutoScalingGroupName=group, **({"NextToken": token} if token else {}))
        found.extend(page["InstanceRefreshes"])
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An instance-refresh update policy with MaxHealthyPercentage 201 fails the update that would
    refresh the group and rolls it back; the same update with 200 refreshes it.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-attribute-updatepolicy.html
    """
    cf = ctx.client("cloudformation")
    asg = ctx.client("autoscaling")
    stack = ctx.unique_name("sim2real-xsvc-maxhealthy-")
    group = ctx.unique_name("sim2real-xsvc-maxhealthy-g-")
    lt_name = ctx.unique_name("sim2real-xsvc-maxhealthy-lt-")

    stack_id = create_stack(ctx, cf, stack, _doc(group, lt_name, "t3.micro", 200))
    status = wait_stack(cf, stack_id, timeout_s=420.0)
    assert status == "CREATE_COMPLETE", (
        f"create ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    assert _group_lt(asg, group) == "1", "the new group does not run launch template version 1"

    # Break one thing: the update that changes the launch template carries 201.
    cf.update_stack(StackName=stack_id, TemplateBody=_doc(group, lt_name, "t3.small", 201))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    events = stack_events(cf, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"the 201 update ended {status!r}: {decisive_rows(events)!r}"
    )
    got = handler_reason(failed_reason(events, "RefreshGroup", "UPDATE_FAILED"), ctx.account)
    assert got == _REFUSED, f"group handler refusal {got!r}, expected {_REFUSED!r}"
    # A rollback may refresh the group back under the prior policy; none runs with 201.
    version, before = _group_lt(asg, group), _refreshes(asg, group)
    over = [r["InstanceRefreshId"] for r in before
            if r.get("Preferences", {}).get("MaxHealthyPercentage") != 200]
    assert (version, over) == ("1", []), (
        f"after the refused update the group runs version {version!r}; "
        f"{len(over)} refresh(es) ran with another MaxHealthyPercentage"
    )

    # The legal neighbour: the identical update with 200 refreshes the group.
    cf.update_stack(StackName=stack_id, TemplateBody=_doc(group, lt_name, "t3.small", 200))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"the 200 update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    known = {r["InstanceRefreshId"] for r in before}
    seen = [(r["Status"], r.get("Preferences", {}).get("MinHealthyPercentage"),
             r.get("Preferences", {}).get("MaxHealthyPercentage"))
            for r in _refreshes(asg, group) if r["InstanceRefreshId"] not in known]
    assert seen == [("Successful", 100, 200)], f"the 200 update ran refreshes {seen!r}"
    version, latest = _group_lt(asg, group), stack_outputs(cf, stack_id)["LaunchVersion"]
    assert (version != "1", version) == (True, latest), (
        f"the group runs version {version!r}; the template's latest version is {latest!r}"
    )

    delete_stack(cf, stack_id)
    left = until(lambda: asg.describe_auto_scaling_groups(
        AutoScalingGroupNames=[group])["AutoScalingGroups"], lambda r: not r, timeout_s=180.0)
    assert left == [], f"{len(left)} group(s) still describe after the stack delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
