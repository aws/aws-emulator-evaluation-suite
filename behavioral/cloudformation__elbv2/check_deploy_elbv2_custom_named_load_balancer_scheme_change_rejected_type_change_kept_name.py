"""deploy-elbv2-custom-named-load-balancer-scheme-change-rejected-type-change-kept-name."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-elbv2-custom-named-load-balancer-scheme-change-rejected-type-change-kept-name"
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


def _template(name, lb_type, scheme):
    """A VPC with an attached gateway, two subnets and one load balancer named ``name``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Vpc": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.74.0.0/16"}},
            "Gateway": {"Type": "AWS::EC2::InternetGateway"},
            "Attachment": {
                "Type": "AWS::EC2::VPCGatewayAttachment",
                "Properties": {"VpcId": {"Ref": "Vpc"}, "InternetGatewayId": {"Ref": "Gateway"}},
            },
            "SubnetOne": _subnet("10.74.1.0/24", 0),
            "SubnetTwo": _subnet("10.74.2.0/24", 1),
            "Balancer": {
                "Type": "AWS::ElasticLoadBalancingV2::LoadBalancer",
                "DependsOn": "Attachment",
                "Properties": {
                    "Name": name,
                    "Type": lb_type,
                    "Scheme": scheme,
                    "Subnets": [{"Ref": "SubnetOne"}, {"Ref": "SubnetTwo"}],
                },
            },
        },
        "Outputs": {
            "BalancerArn": {"Value": {"Ref": "Balancer"}},
            "VpcId": {"Value": {"Ref": "Vpc"}},
        },
    })


def _named(elbv2, name):
    """``[(ARN, Type, Scheme)]`` of the load balancers DescribeLoadBalancers returns for ``name``."""
    rows = elbv2.describe_load_balancers(Names=[name])["LoadBalancers"]
    return [(lb["LoadBalancerArn"], lb["Type"], lb["Scheme"]) for lb in rows]


def _in_vpc(elbv2, vpc_id):
    """``[(ARN, Type, Scheme)]`` of every listed load balancer in ``vpc_id``, across all pages."""
    return sorted((b["LoadBalancerArn"], b["Type"], b["Scheme"])
                  for b in paginate(elbv2, "describe_load_balancers", "LoadBalancers")
                  if b["VpcId"] == vpc_id)


def _balancer_rows(cf, stack_id, since):
    """Decisive ``Balancer`` rows of the events whose ids are not in ``since``, oldest first."""
    return [(e["LogicalResourceId"], e["ResourceStatus"]) for e in stack_events(cf, stack_id)
            if e["LogicalResourceId"] == "Balancer" and e["EventId"] not in since
            and not e["ResourceStatus"].endswith("_IN_PROGRESS")]


def _update(cf, stack_id, template):
    """UpdateStack to ``template``; return (terminal status, the Balancer's new decisive rows)."""
    seen = {e["EventId"] for e in stack_events(cf, stack_id)}
    cf.update_stack(StackName=stack_id, TemplateBody=template)
    status = wait_stack(cf, stack_id, timeout_s=_STACK_WAIT_S)
    return status, _balancer_rows(cf, stack_id, seen)


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Scheme change on a custom-named application load balancer fails on it and rolls back.

    The original keeps its ARN, type and scheme with no second balancer, while a Type change under
    the same Name replaces it: a network balancer of that name, and the original ARN not found.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-elasticloadbalancingv2-loadbalancer.html
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-cfn-updating-stacks-update-behaviors.html
    """
    cf = ctx.client("cloudformation")
    elbv2 = ctx.client("elbv2")
    stack = ctx.unique_name("sim2real-xsvc-lbname-")
    name = ctx.unique_name("sim2real-lbn-")
    assert len(name) <= 32, f"a load balancer name holds 32 characters, got {len(name)}"

    stack_id = create_stack(ctx, cf, stack, _template(name, "application", "internal"))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_WAIT_S)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    first_arn, vpc_id = out["BalancerArn"], out["VpcId"]
    named = until(lambda: _named(elbv2, name), bool)
    assert named == [(first_arn, "application", "internal")], (
        f"by name: {[r[1:] for r in named]!r}, ARN equal to Ref {[r[0] == first_arn for r in named]!r}"
    )

    # The break: a Scheme change under the kept Name fails on the Balancer and rolls back.
    status, rows = _update(cf, stack_id, _template(name, "application", "internet-facing"))
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"a Scheme change under a kept custom Name ended {status!r}, expected a rollback"
    )
    assert rows[:1] == [("Balancer", "UPDATE_FAILED")], (
        f"the Balancer must be the resource whose update failed, its rows were {rows!r}"
    )
    assert stack_outputs(cf, stack_id)["BalancerArn"] == first_arn, "Ref moved after a rollback"
    kept = _in_vpc(elbv2, vpc_id)
    assert kept == [(first_arn, "application", "internal")], (
        f"after the rollback the stack's VPC holds {[r[1:] for r in kept]!r}, "
        f"original ARN {[r[0] == first_arn for r in kept]!r}"
    )

    # Control: Type is create-only too, and a network balancer may take the same name.
    status, rows = _update(cf, stack_id, _template(name, "network", "internal"))
    assert status == "UPDATE_COMPLETE", f"a Type change under the same Name ended {status!r}: {rows!r}"
    second_arn = stack_outputs(cf, stack_id)["BalancerArn"]
    assert second_arn != first_arn, "a Type change must yield a new load balancer ARN"
    named = until(lambda: _named(elbv2, name), lambda r: [x[0] for x in r] == [second_arn])
    assert named == [(second_arn, "network", "internal")], (
        f"by name after the Type change: {[r[1:] for r in named]!r}"
    )
    until_raises(lambda: elbv2.describe_load_balancers(LoadBalancerArns=[first_arn]))
    expect_error(lambda: elbv2.describe_load_balancers(LoadBalancerArns=[first_arn]), *_LB_GONE)

    delete_stack(cf, stack_id)
    until_raises(lambda: elbv2.describe_load_balancers(LoadBalancerArns=[second_arn]))
    expect_error(lambda: elbv2.describe_load_balancers(LoadBalancerArns=[second_arn]), *_LB_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
