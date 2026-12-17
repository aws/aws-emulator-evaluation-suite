"""deploy-elbv2-load-balancer-type-change-replaces-and-deletes-original."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-elbv2-load-balancer-type-change-replaces-and-deletes-original"
GROUP = "deploy"
SERVICES = ["cloudformation", "elbv2"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per-stack delete deadline


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; an undeclared ``key`` fails."""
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
    """Assert ``fn()`` raises exactly ``(code, message)``; on success ``undo(result)`` runs first."""
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


_LB_GONE = ("LoadBalancerNotFound", "One or more load balancers not found")
# Provisioning a load balancer and releasing its network interfaces take minutes.
_STACK_WAIT_S = 900.0


def _subnet(cidr, index):
    return {
        "Type": "AWS::EC2::Subnet",
        "Properties": {
            "VpcId": {"Ref": "Vpc"},
            "CidrBlock": cidr,
            "AvailabilityZone": {"Fn::Select": [index, {"Fn::GetAZs": ""}]},
        },
    }


def _template(lb_type, label):
    """A VPC with two subnets in two zones and one internal load balancer of ``lb_type``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Vpc": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.73.0.0/16"}},
            "SubnetOne": _subnet("10.73.1.0/24", 0),
            "SubnetTwo": _subnet("10.73.2.0/24", 1),
            "Balancer": {
                "Type": "AWS::ElasticLoadBalancingV2::LoadBalancer",
                "Properties": {
                    "Type": lb_type,
                    "Scheme": "internal",
                    "Subnets": [{"Ref": "SubnetOne"}, {"Ref": "SubnetTwo"}],
                    "Tags": [{"Key": "sim2real-label", "Value": label}],
                },
            },
        },
        "Outputs": {
            "BalancerArn": {"Value": {"Ref": "Balancer"}},
            "BalancerName": {"Value": {"Fn::GetAtt": ["Balancer", "LoadBalancerName"]}},
            "VpcId": {"Value": {"Ref": "Vpc"}},
            "SubnetIds": {"Value": {"Fn::Join": [",", [{"Ref": "SubnetOne"},
                                                        {"Ref": "SubnetTwo"}]]}},
        },
    })


def _listed(elbv2, name):
    """Every DescribeLoadBalancers row, across all pages, whose name is ``name``."""
    return [lb for lb in paginate(elbv2, "describe_load_balancers", "LoadBalancers")
            if lb["LoadBalancerName"] == name]


def _view(lb):
    """The fields of a DescribeLoadBalancers row the template decides."""
    return {
        "Type": lb["Type"],
        "Scheme": lb["Scheme"],
        "VpcId": lb["VpcId"],
        "Subnets": sorted(z["SubnetId"] for z in lb["AvailabilityZones"]),
    }


def _labels(elbv2, arn):
    (desc,) = elbv2.describe_tags(ResourceArns=[arn])["TagDescriptions"]
    return {t["Key"]: t["Value"] for t in desc["Tags"] if t["Key"] == "sim2real-label"}


def _update(cf, stack_id, template):
    cf.update_stack(StackName=stack_id, TemplateBody=template)
    status = wait_stack(cf, stack_id, timeout_s=_STACK_WAIT_S)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))[-8:]!r}"
    )
    return stack_outputs(cf, stack_id)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing Type on a CloudFormation load balancer creates a new one and deletes the original.

    A tag change keeps the same ARN; application to network yields a new ARN of type network in the
    same subnets, the original answers LoadBalancerNotFound, and so does the new one after delete.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-elasticloadbalancingv2-loadbalancer.html
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-cfn-updating-stacks-update-behaviors.html
    """
    cf = ctx.client("cloudformation")
    elbv2 = ctx.client("elbv2")
    stack = ctx.unique_name("sim2real-xsvc-lbtype-")

    stack_id = create_stack(ctx, cf, stack, _template("application", "first"))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_WAIT_S)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    first_arn, first_name = out["BalancerArn"], out["BalancerName"]
    network = {"VpcId": out["VpcId"], "Subnets": sorted(out["SubnetIds"].split(","))}

    # Ref against an independent, paginated listing by the GetAtt name.
    rows = until(lambda: _listed(elbv2, first_name), bool)
    assert [r["LoadBalancerArn"] for r in rows] == [first_arn], (
        f"DescribeLoadBalancers lists {len(rows)} row(s) named like the stack's balancer, "
        f"ARN equal to Ref: {[r['LoadBalancerArn'] == first_arn for r in rows]!r}"
    )
    want_first = {"Type": "application", "Scheme": "internal", **network}
    assert _view(rows[0]) == want_first, f"created balancer {_view(rows[0])!r} != {want_first!r}"
    assert _labels(elbv2, first_arn) == {"sim2real-label": "first"}, (
        f"created balancer label tags {_labels(elbv2, first_arn)!r}"
    )

    # In-place control: a tag change keeps the same physical balancer.
    out = _update(cf, stack_id, _template("application", "second"))
    assert out["BalancerArn"] == first_arn, "a tag change must not replace the load balancer"
    labels = until(lambda: _labels(elbv2, first_arn), lambda t: t.get("sim2real-label") == "second")
    assert labels == {"sim2real-label": "second"}, f"label after tag update {labels!r}"

    # Type is create-only: the update builds a new balancer and the cleanup deletes the original.
    out = _update(cf, stack_id, _template("network", "second"))
    second_arn, second_name = out["BalancerArn"], out["BalancerName"]
    assert second_arn != first_arn, "a Type change must yield a new load balancer ARN"
    (second,) = elbv2.describe_load_balancers(LoadBalancerArns=[second_arn])["LoadBalancers"]
    want_second = {"Type": "network", "Scheme": "internal", **network}
    assert _view(second) == want_second, f"replacement {_view(second)!r} != {want_second!r}"
    assert second["LoadBalancerName"] == second_name, (
        f"GetAtt LoadBalancerName differs from the replacement's name: {second_name!r}"
    )
    assert _labels(elbv2, second_arn) == {"sim2real-label": "second"}, (
        f"replacement label tags {_labels(elbv2, second_arn)!r}"
    )
    (resource,) = [r for r in cf.describe_stack_resources(StackName=stack_id)["StackResources"]
                   if r["LogicalResourceId"] == "Balancer"]
    assert resource["PhysicalResourceId"] == second_arn, (
        "the stack's Balancer must now point at the replacement"
    )

    until_raises(lambda: elbv2.describe_load_balancers(LoadBalancerArns=[first_arn]))
    expect_error(lambda: elbv2.describe_load_balancers(LoadBalancerArns=[first_arn]), *_LB_GONE)
    try:
        gone = elbv2.describe_load_balancers(Names=[first_name])
    except ClientError as exc:
        err = exc.response["Error"]
        assert err.get("Code") == "LoadBalancerNotFound", f"by original name: {err.get('Code')!r}"
        assert err.get("Message", "").endswith("' not found"), "by original name: not 'not found'"
    else:
        raise AssertionError(f"the original name still resolves: {gone['LoadBalancers']!r}")

    delete_stack(cf, stack_id)
    until_raises(lambda: elbv2.describe_load_balancers(LoadBalancerArns=[second_arn]))
    expect_error(lambda: elbv2.describe_load_balancers(LoadBalancerArns=[second_arn]), *_LB_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
