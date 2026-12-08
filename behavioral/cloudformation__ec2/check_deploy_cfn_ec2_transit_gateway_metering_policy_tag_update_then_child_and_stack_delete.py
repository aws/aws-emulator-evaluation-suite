"""deploy-cfn-ec2-transit-gateway-metering-policy-tag-update-then-child-and-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-ec2-transit-gateway-metering-policy-tag-update-then-child-and-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2"]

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


def expect_error(fn, code, message, ident):
    """Assert ``fn()`` raises exactly ``code`` and ``message``, the run's ``ident`` read as <id>.

    Masking the id keeps the expected message the same whatever id a run is given.
    """
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err.get("Code"), (err.get("Message") or "").replace(ident, "<id>"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_STACK_WAIT_S = 900.0  # a transit gateway takes minutes to become available and to delete


def _template(label, tier, with_policy=True):
    resources = {"Gateway": {"Type": "AWS::EC2::TransitGateway", "Properties": {
        "Description": label,
        "DefaultRouteTableAssociation": "disable",
        "DefaultRouteTablePropagation": "disable",
    }}}
    outputs = {"GatewayRef": {"Value": {"Ref": "Gateway"}}}
    if with_policy:
        resources["Metering"] = {"Type": "AWS::EC2::TransitGatewayMeteringPolicy", "Properties": {
            "TransitGatewayId": {"Ref": "Gateway"},
            "Tags": [{"Key": "sim2real-tier", "Value": tier}],
        }}
        outputs.update({
            "PolicyRef": {"Value": {"Ref": "Metering"}},
            "PolicyId": {"Value": {"Fn::GetAtt": ["Metering", "TransitGatewayMeteringPolicyId"]}},
            "PolicyState": {"Value": {"Fn::GetAtt": ["Metering", "State"]}},
        })
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": outputs,
    })


def _user_tags(resource):
    """The resource's tags without the aws: system tags CloudFormation adds."""
    return {t["Key"]: t["Value"] for t in resource.get("Tags", [])
            if not t["Key"].startswith("aws:")}


def _policies_on(ec2, gateway_id):
    """Every metering policy of the gateway that is not deleted, across every page."""
    rows, kw = [], {"MaxResults": 100}
    while True:
        page = ec2.describe_transit_gateway_metering_policies(**kw)
        rows += [p for p in page.get("TransitGatewayMeteringPolicies", [])
                 if p.get("TransitGatewayId") == gateway_id and p.get("State") != "deleted"]
        if not page.get("NextToken"):
            return rows
        kw["NextToken"] = page["NextToken"]


def _summary(policy):
    return (policy["TransitGatewayMeteringPolicyId"], policy["TransitGatewayId"],
            policy["State"], policy.get("MiddleboxAttachmentIds", []), _user_tags(policy))


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A CloudFormation transit gateway metering policy reads back through EC2 by id and tags.

    A tag update keeps the same policy, an update dropping it removes it from the live gateway, and
    the stack delete removes the gateway.
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-cfnmeter-")

    stack_id = create_stack(ctx, cf, stack, _template(stack, "blue"))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_WAIT_S)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    gateway_id, policy_id = out["GatewayRef"], out["PolicyRef"]
    assert out["PolicyId"] == policy_id, f"GetAtt Id {out['PolicyId']!r} != Ref {policy_id!r}"

    # Ref against the gateway's policies in the full listing, polled until it settles.
    listed = until(lambda: _policies_on(ec2, gateway_id), lambda r: len(r) == 1
                   and r[0]["State"] == "available")
    want = (policy_id, gateway_id, "available", [], {"sim2real": stack, "sim2real-tier": "blue"})
    assert [_summary(p) for p in listed] == [want], f"listed {listed!r}, expected {want!r}"
    assert out["PolicyState"] == "available", f"GetAtt State {out['PolicyState']!r}"

    # Tags update in place: the same policy id carries the new value and no longer the old one.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(stack, "green"))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_WAIT_S)
    assert status == "UPDATE_COMPLETE", f"tag update ended {status!r}"
    assert stack_outputs(cf, stack_id)["PolicyRef"] == policy_id, "the tag update replaced the policy"
    want = (policy_id, gateway_id, "available", [], {"sim2real": stack, "sim2real-tier": "green"})
    retagged = until(lambda: [_summary(p) for p in _policies_on(ec2, gateway_id)],
                     lambda r: r == [want])
    assert retagged == [want], f"after the tag update {retagged!r}, expected {want!r}"

    # Child before parent: the update drops only the policy while the gateway stays available.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(stack, "green", with_policy=False))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_WAIT_S)
    assert status == "UPDATE_COMPLETE", f"policy-removing update ended {status!r}"
    remaining = until(lambda: _policies_on(ec2, gateway_id), lambda r: r == [])
    assert remaining == [], f"policies still on the gateway: {remaining!r}"
    dropped = ("InvalidTransitGatewayMeteringPolicyId.NotFound",
               "Transit Gateway Metering Policy Id <id> was deleted or does not exist.")
    expect_error(lambda: ec2.describe_transit_gateway_metering_policies(
        TransitGatewayMeteringPolicyIds=[policy_id]), *dropped, policy_id)
    gateway = ec2.describe_transit_gateways(TransitGatewayIds=[gateway_id])["TransitGateways"]
    assert [(g["TransitGatewayId"], g["State"]) for g in gateway] == [(gateway_id, "available")], (
        f"the gateway reads {gateway!r} after its policy was dropped"
    )

    delete_stack(cf, stack_id)
    gone = until(lambda: ec2.describe_transit_gateways(
        TransitGatewayIds=[gateway_id])["TransitGateways"],
        lambda r: [g["State"] for g in r] == ["deleted"])
    assert [(g["TransitGatewayId"], g["State"]) for g in gone] == [(gateway_id, "deleted")], (
        f"the gateway reads {gone!r} after the stack delete"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
