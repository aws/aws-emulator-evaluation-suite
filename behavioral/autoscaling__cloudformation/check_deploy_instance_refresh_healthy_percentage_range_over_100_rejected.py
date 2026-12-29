"""deploy-instance-refresh-healthy-percentage-range-over-100-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-instance-refresh-healthy-percentage-range-over-100-rejected"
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

_AMI = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
# Both are in range on their own; only the twin's MaxHealthyPercentage, and so the range, differs.
_GOOD = {"MinHealthyPercentage": 99, "MaxHealthyPercentage": 199}
_BAD = {"MinHealthyPercentage": 99, "MaxHealthyPercentage": 200}
# The handler wraps the Auto Scaling refusal; only its structured parts are compared.
_WRAPPED = re.compile(
    r"^Resource handler returned message: \"(?P<message>.*) "
    r"\(Service: (?P<service>[A-Za-z]+), Status Code: (?P<status>\d+), Request ID: [^)]+\) "
    r"\(SDK Attempt Count: \d+\)\" "
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)
_MEMBER = re.compile(r"\b[A-Z][a-z]+HealthyPercentage\b")


def _template(group, instance_type, preferences):
    """An empty group in its own subnet under a refresh policy with ``preferences``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"ImageId": {"Type": "AWS::SSM::Parameter::Value<AWS::EC2::Image::Id>",
                                   "Default": _AMI}},
        "Resources": {
            "Vpc": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.64.0.0/16"}},
            "Subnet": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Vpc"}, "CidrBlock": "10.64.1.0/24",
                "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]}}},
            "Template": {"Type": "AWS::EC2::LaunchTemplate", "Properties": {
                "LaunchTemplateData": {"ImageId": {"Ref": "ImageId"},
                                       "InstanceType": instance_type}}},
            "Group": {
                "Type": "AWS::AutoScaling::AutoScalingGroup",
                "Properties": {
                    "AutoScalingGroupName": group,
                    "MinSize": "0", "MaxSize": "1", "DesiredCapacity": "0",
                    "VPCZoneIdentifier": [{"Ref": "Subnet"}],
                    "LaunchTemplate": {
                        "LaunchTemplateId": {"Ref": "Template"},
                        "Version": {"Fn::GetAtt": ["Template", "LatestVersionNumber"]}},
                },
                "UpdatePolicy": {"AutoScalingInstanceRefresh": {
                    "Strategy": "Rolling", "Preferences": preferences}},
            },
        },
        "Outputs": {"TemplateId": {"Value": {"Ref": "Template"}}},
    })


def _refreshes(asg, group):
    """Every instance refresh of ``group``, following NextToken (the call has no paginator)."""
    rows, kw = [], {"AutoScalingGroupName": group}
    while True:
        page = asg.describe_instance_refreshes(**kw)
        rows.extend(page["InstanceRefreshes"])
        if not page.get("NextToken"):
            return rows
        kw["NextToken"] = page["NextToken"]


def _group_template(asg, group):
    groups = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"]
    return [(g["LaunchTemplate"]["LaunchTemplateId"], g["LaunchTemplate"]["Version"])
            for g in groups]


def _update(cf, stack_id, template):
    cf.update_stack(StackName=stack_id, TemplateBody=template,
                    Parameters=[{"ParameterKey": "ImageId", "UsePreviousValue": True}])
    return wait_stack(cf, stack_id, timeout_s=900.0)


def _since_update(events):
    """Rows from the stack's most recent user-initiated UPDATE_IN_PROGRESS onwards."""
    starts = [i for i, e in enumerate(events)
              if e["LogicalResourceId"] == e["StackName"]
              and e["ResourceStatus"] == "UPDATE_IN_PROGRESS"]
    assert starts, f"no stack update row in {decisive_rows(events)!r}"
    return events[starts[-1]:]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A refresh policy whose MaxHealthyPercentage exceeds MinHealthyPercentage by 101 fails.

    The update rolls back; the same update with a range of 100 (99 to 199) refreshes the group.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-attribute-updatepolicy.html
    """
    cf = ctx.client("cloudformation")
    asg = ctx.client("autoscaling")
    stack = ctx.unique_name("sim2real-xsvc-irspan-")
    group = ctx.unique_name("sim2real-xsvc-irspan-g-")

    stack_id = create_stack(ctx, cf, stack, _template(group, "t3.micro", _GOOD))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    template_id = stack_outputs(cf, stack_id)["TemplateId"]
    assert _group_template(asg, group) == [(template_id, "1")], (
        f"new group launch template {_group_template(asg, group)!r}"
    )

    # The out-of-range preference reaches Auto Scaling only when a refresh starts.
    status = _update(cf, stack_id, _template(group, "t3.small", _BAD))
    rows = _since_update(stack_events(cf, stack_id))
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"out-of-range update ended {status!r}: {decisive_rows(rows)!r}"
    )
    failed = [e.get("ResourceStatusReason") for e in rows
              if e["ResourceStatus"] == "UPDATE_FAILED"]
    assert [e["LogicalResourceId"] for e in rows if e["ResourceStatus"] == "UPDATE_FAILED"] == [
        "Group"], f"failed rows {decisive_rows(rows)!r}"
    m = _WRAPPED.match(failed[0] or "")
    assert m is not None, f"group failure is not an Auto Scaling validation refusal: {failed!r}"
    got = (m["code"], m["service"], m["status"])
    assert got == ("InvalidRequest", "AutoScaling", "400"), f"refusal source {got!r}"
    # Only the members the message names and the bound it states are compared.
    named = (sorted(set(_MEMBER.findall(m["message"]))), re.findall(r"\d+", m["message"]))
    assert named == (["MaxHealthyPercentage", "MinHealthyPercentage"], ["100"]), (
        f"refused (members, bound) {named!r}: {failed!r}"
    )
    after_bad = _refreshes(asg, group)
    assert _group_template(asg, group) == [(template_id, "1")], (
        f"group launch template after the rollback {_group_template(asg, group)!r}"
    )
    assert all(r["Status"] == "Successful" for r in after_bad), f"refreshes {after_bad!r}"

    # Positive control: the identical update with the in-range neighbour refreshes the group.
    status = _update(cf, stack_id, _template(group, "t3.small", _GOOD))
    assert status == "UPDATE_COMPLETE", (
        f"in-range update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    moved = _group_template(asg, group)
    assert len(moved) == 1 and moved[0][0] == template_id and moved[0][1] != "1", (
        f"group launch template after the in-range update {moved!r}"
    )
    seen = {r["InstanceRefreshId"] for r in after_bad}
    fresh = [r for r in _refreshes(asg, group) if r["InstanceRefreshId"] not in seen]
    assert [r["Status"] for r in fresh] == ["Successful"], f"new refreshes {fresh!r}"
    prefs = fresh[0].get("Preferences", {})
    got_prefs = {k: prefs.get(k) for k in _GOOD}
    assert got_prefs == _GOOD, f"control refresh preferences {prefs!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
