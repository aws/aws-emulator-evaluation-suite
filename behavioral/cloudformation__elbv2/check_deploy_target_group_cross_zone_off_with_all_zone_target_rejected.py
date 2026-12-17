"""deploy-target-group-cross-zone-off-with-all-zone-target-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-target-group-cross-zone-off-with-all-zone-target-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "elbv2"]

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


# ---- The template and the target-group reads ----

_CROSS_ZONE = "load_balancing.cross_zone.enabled"
# A private address outside the template's VPC range: an off-VPC IP target needs a zone value.
_OFF_VPC_IP = "192.168.77.10"
_VPC_CIDR = "10.61.0.0/16"
_SUBNET_CIDR = "10.61.1.0/24"
_REFUSED = (
    "InvalidConfigurationRequest",
    "You cannot disable cross-zone for this target group since it has targets that have "
    "'all' Availability Zones associated",
)


def _template(tg_name, target_zone, cross_zone_off):
    """VPC, one subnet and an HTTP ip target group with one off-VPC target in ``target_zone``.

    ``target_zone`` None places the target in the subnet's zone.
    """
    zone = target_zone if target_zone is not None else {"Fn::GetAtt": ["Subnet", "AvailabilityZone"]}
    tg_props = {
        "Name": tg_name,
        "TargetType": "ip",
        "Protocol": "HTTP",
        "Port": 80,
        "VpcId": {"Ref": "Vpc"},
        "Targets": [{"Id": _OFF_VPC_IP, "Port": 80, "AvailabilityZone": zone}],
    }
    if cross_zone_off:
        tg_props["TargetGroupAttributes"] = [{"Key": _CROSS_ZONE, "Value": "false"}]
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Vpc": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": _VPC_CIDR}},
            "Subnet": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Vpc"},
                "CidrBlock": _SUBNET_CIDR,
                "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]},
            }},
            "TargetGroup": {"Type": "AWS::ElasticLoadBalancingV2::TargetGroup",
                            "Properties": tg_props},
        },
        "Outputs": {
            "TargetGroupArn": {"Value": {"Ref": "TargetGroup"}},
            "SubnetZone": {"Value": {"Fn::GetAtt": ["Subnet", "AvailabilityZone"]}},
        },
    })


def _cross_zone(elbv2, arn):
    attrs = elbv2.describe_target_group_attributes(TargetGroupArn=arn)["Attributes"]
    return {a["Key"]: a["Value"] for a in attrs}.get(_CROSS_ZONE)


def _targets(elbv2, arn):
    rows = elbv2.describe_target_health(TargetGroupArn=arn)["TargetHealthDescriptions"]
    return sorted(
        (r["Target"]["Id"], r["Target"].get("Port"), r["Target"].get("AvailabilityZone"))
        for r in rows
    )


def _update(cf, stack_id, template):
    cf.update_stack(StackName=stack_id, TemplateBody=template)
    return wait_stack(cf, stack_id, timeout_s=420.0)


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Cross-zone load balancing cannot be turned off while a target's zone is 'all'.

    The API refuses it and a stack update setting it rolls back; once the target names a zone,
    the same update deploys and Elastic Load Balancing reads cross-zone off.
    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/edit-target-group-attributes.html
    """
    cf = ctx.client("cloudformation")
    elbv2 = ctx.client("elbv2")
    stack = ctx.unique_name("sim2real-xsvc-xzall-")
    tg_name = ctx.unique_name("sim2real-xz-")[:32]

    stack_id = create_stack(ctx, cf, stack, _template(tg_name, "all", False))
    status = wait_stack(cf, stack_id, timeout_s=420.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    arn = out["TargetGroupArn"]
    subnet_zone = out["SubnetZone"]

    # Ref against an independent describe by the declared name.
    listed = paginate(elbv2, "describe_target_groups", "TargetGroups", Names=[tg_name])
    assert [g["TargetGroupArn"] for g in listed] == [arn], (
        f"DescribeTargetGroups by name returned {len(listed)} group(s), none or other than the Ref"
    )
    assert _targets(elbv2, arn) == [(_OFF_VPC_IP, 80, "all")], (
        f"registered targets {_targets(elbv2, arn)!r}"
    )
    before = _cross_zone(elbv2, arn)
    assert before == "use_load_balancer_configuration", f"{_CROSS_ZONE} reads {before!r}"

    # The API refuses the attribute directly, and nothing changes.
    expect_error(
        lambda: elbv2.modify_target_group_attributes(
            TargetGroupArn=arn, Attributes=[{"Key": _CROSS_ZONE, "Value": "false"}]),
        *_REFUSED,
    )
    assert _cross_zone(elbv2, arn) == before, f"after the refusal {_cross_zone(elbv2, arn)!r}"

    # The same attribute through a stack update fails on the target group and rolls back.
    status = _update(cf, stack_id, _template(tg_name, "all", True))
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"cross-zone-off update ended {status!r}"
    rows = decisive_rows(stack_events(cf, stack_id), "TargetGroup")
    assert ("TargetGroup", "UPDATE_FAILED") in rows, f"target group rows {rows!r}"
    after_rollback = _cross_zone(elbv2, arn)
    assert after_rollback == before, f"after the rollback {_CROSS_ZONE} reads {after_rollback!r}"
    assert _targets(elbv2, arn) == [(_OFF_VPC_IP, 80, "all")], (
        f"after the rollback targets {_targets(elbv2, arn)!r}"
    )

    # Restore: the target names the subnet's zone, then the identical attribute delta deploys.
    status = _update(cf, stack_id, _template(tg_name, None, False))
    assert status == "UPDATE_COMPLETE", f"zone-naming update ended {status!r}"
    moved = until(lambda: _targets(elbv2, arn),
                  lambda t: t == [(_OFF_VPC_IP, 80, subnet_zone)])
    assert moved == [(_OFF_VPC_IP, 80, subnet_zone)], f"targets {moved!r}"
    status = _update(cf, stack_id, _template(tg_name, None, True))
    assert status == "UPDATE_COMPLETE", (
        f"cross-zone-off update with a zoned target ended {status!r}: "
        f"{decisive_rows(stack_events(cf, stack_id), 'TargetGroup')!r}"
    )
    off = _cross_zone(elbv2, arn)
    assert off == "false", f"{_CROSS_ZONE} reads {off!r} after the update"

    delete_stack(cf, stack_id)
    expect_error(
        lambda: elbv2.describe_target_groups(TargetGroupArns=[arn]),
        "TargetGroupNotFound", "One or more target groups not found",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
