"""cfn-ip-target-in-all-zones-blocks-cross-zone-off-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-ip-target-in-all-zones-blocks-cross-zone-off-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "elbv2"]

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


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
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


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_CROSS_ZONE = "load_balancing.cross_zone.enabled"
_REFUSED = (
    "InvalidConfigurationRequest",
    "You cannot disable cross-zone for this target group since it has targets that have 'all' "
    "Availability Zones associated",
)
_OUTSIDE_IP = "192.168.40.10"


def _template(tg_name):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Vpc": {"Type": "AWS::EC2::VPC", "Properties": {
                "CidrBlock": "10.20.0.0/16",
                "Tags": [{"Key": "Name", "Value": tg_name}],
            }},
            "Group": {"Type": "AWS::ElasticLoadBalancingV2::TargetGroup", "Properties": {
                "Name": tg_name,
                "TargetType": "ip",
                "Protocol": "HTTP",
                "Port": 80,
                "VpcId": {"Ref": "Vpc"},
                "TargetGroupAttributes": [
                    {"Key": "deregistration_delay.timeout_seconds", "Value": "0"},
                ],
                # An address outside the VPC is registered for every zone.
                "Targets": [{"Id": _OUTSIDE_IP, "Port": 80, "AvailabilityZone": "all"}],
            }},
        },
        "Outputs": {
            "GroupRef": {"Value": {"Ref": "Group"}},
            "GroupName": {"Value": {"Fn::GetAtt": ["Group", "TargetGroupName"]}},
        },
    })


def _targets(elbv2, tg_arn):
    rows = elbv2.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]
    return sorted((r["Target"]["Id"], r["Target"]["Port"], r["Target"].get("AvailabilityZone"))
                  for r in rows)


def _cross_zone(elbv2, tg_arn):
    attrs = elbv2.describe_target_group_attributes(TargetGroupArn=tg_arn)["Attributes"]
    return {a["Key"]: a["Value"] for a in attrs}.get(_CROSS_ZONE)


def _set_cross_zone(elbv2, tg_arn, value):
    return elbv2.modify_target_group_attributes(
        TargetGroupArn=tg_arn, Attributes=[{"Key": _CROSS_ZONE, "Value": value}]
    )


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack-registered IP target in AvailabilityZone "all" makes ELB refuse turning the target
    group's cross-zone load balancing off; enabling it is accepted, and off succeeds once it is gone.
    """
    cf = ctx.client("cloudformation")
    elbv2 = ctx.client("elbv2")
    stack = ctx.unique_name("sim2real-cfnazall-")
    tg_name = ctx.unique_name("sim2real-tgall-")

    stack_id = create_stack(ctx, cf, stack, _template(tg_name))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    listed = elbv2.describe_target_groups(Names=[tg_name])["TargetGroups"]
    assert [g["TargetGroupArn"] for g in listed] == [out["GroupRef"]], (
        f"DescribeTargetGroups by name found {listed!r} for Ref {out['GroupRef']!r}"
    )
    assert out["GroupName"] == tg_name, f"GetAtt TargetGroupName {out['GroupName']!r}"
    tg_arn = out["GroupRef"]

    want = [(_OUTSIDE_IP, 80, "all")]
    got = until(lambda: _targets(elbv2, tg_arn), lambda t: t == want)
    assert got == want, f"the stack's target reads {got!r}, expected {want!r}"

    # Legal neighbour: turning cross-zone on is accepted with the all-zones target registered.
    _set_cross_zone(elbv2, tg_arn, "true")
    assert _cross_zone(elbv2, tg_arn) == "true", (
        f"after enabling, {_CROSS_ZONE} reads {_cross_zone(elbv2, tg_arn)!r}"
    )

    expect_error(lambda: _set_cross_zone(elbv2, tg_arn, "false"), *_REFUSED)
    assert _cross_zone(elbv2, tg_arn) == "true", (
        f"the refused change still moved {_CROSS_ZONE} to {_cross_zone(elbv2, tg_arn)!r}"
    )

    # Restore: once the all-zones target is gone, the identical call succeeds.
    elbv2.deregister_targets(
        TargetGroupArn=tg_arn,
        Targets=[{"Id": _OUTSIDE_IP, "Port": 80, "AvailabilityZone": "all"}],
    )
    got = until(lambda: _targets(elbv2, tg_arn), lambda t: t == [], timeout_s=120.0)
    assert got == [], f"the deregistered target still reads {got!r}"
    _set_cross_zone(elbv2, tg_arn, "false")
    assert _cross_zone(elbv2, tg_arn) == "false", (
        f"after the target left, {_CROSS_ZONE} reads {_cross_zone(elbv2, tg_arn)!r}"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: elbv2.describe_target_groups(TargetGroupArns=[tg_arn]))
    expect_error(
        lambda: elbv2.describe_target_groups(TargetGroupArns=[tg_arn]),
        "TargetGroupNotFound", "One or more target groups not found",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
