"""deploy-rtbfabric-responder-gateway-stack-round-trip-then-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-rtbfabric-responder-gateway-stack-round-trip-then-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "rtbfabric"]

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

_PORT = 8080
_DESCRIPTION = "bid responder for the round trip"
_GATEWAY_ID = re.compile(r"rtb-gw-[a-z0-9-]{1,25}")  # the model's GatewayId pattern


def _template(label, domain):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Net": {"Type": "AWS::EC2::VPC", "Properties": {
                "CidrBlock": "10.71.0.0/16", "Tags": [{"Key": "Name", "Value": label}],
            }},
            "NetSubnet": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Net"}, "CidrBlock": "10.71.4.0/24",
                "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]},
            }},
            "NetGroup": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
                "GroupDescription": "responder gateway placement, no ingress",
                "VpcId": {"Ref": "Net"},
            }},
            "Responder": {"Type": "AWS::RTBFabric::ResponderGateway", "Properties": {
                "VpcId": {"Ref": "Net"},
                "SubnetIds": [{"Ref": "NetSubnet"}],
                "SecurityGroupIds": [{"Fn::GetAtt": ["NetGroup", "GroupId"]}],
                "Port": _PORT,
                "Protocol": "HTTP",
                "DomainName": domain,
                "Description": _DESCRIPTION,
                "Tags": [{"Key": "sim2real-role", "Value": "responder"}],
            }},
        },
        "Outputs": {
            "GatewayRef": {"Value": {"Ref": "Responder"}},
            "GatewayArn": {"Value": {"Fn::GetAtt": ["Responder", "Arn"]}},
            "GatewayId": {"Value": {"Fn::GetAtt": ["Responder", "GatewayId"]}},
            "GatewayStatus": {"Value": {"Fn::GetAtt": ["Responder", "ResponderGatewayStatus"]}},
            "VpcId": {"Value": {"Ref": "Net"}},
            "SubnetId": {"Value": {"Ref": "NetSubnet"}},
            "GroupId": {"Value": {"Fn::GetAtt": ["NetGroup", "GroupId"]}},
        },
    })


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation responder gateway reads back through RTB Fabric, then its stack delete removes it.

    The gateway is listed, its Ref and Arn are the gateway ARN, and every templated property and tag
    equals the service's read of it.
    """
    cf = ctx.client("cloudformation")
    rtb = ctx.client("rtbfabric")
    stack = ctx.unique_name("sim2real-cfnrtb-rg-")
    domain = f"{stack.lower()}.example.com"

    stack_id = create_stack(ctx, cf, stack, _template(stack, domain))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    gateway_id = out["GatewayId"]
    assert _GATEWAY_ID.fullmatch(gateway_id), f"GetAtt GatewayId {gateway_id!r} is not a gateway id"
    arn = f"arn:{partition}:rtbfabric:{ctx.region}:{ctx.account}:gateway/{gateway_id}"

    # The GetAtt GatewayId against an independent, paginated list of the account's gateways.
    listed = until(lambda: paginate(rtb, "list_responder_gateways", "gatewayIds"),
                   lambda ids: gateway_id in ids)
    assert listed.count(gateway_id) == 1, f"gateway listed {listed.count(gateway_id)} times"
    assert (out["GatewayRef"], out["GatewayArn"]) == (arn, arn), (
        f"Ref {out['GatewayRef']!r} and GetAtt Arn {out['GatewayArn']!r}, expected {arn!r}"
    )

    got = rtb.get_responder_gateway(gatewayId=gateway_id)
    assert got["status"] == "ACTIVE", f"gateway reads status {got['status']!r} after CREATE_COMPLETE"
    assert out["GatewayStatus"] == got["status"], (
        f"GetAtt ResponderGatewayStatus {out['GatewayStatus']!r}, service {got['status']!r}"
    )
    fields = {k: got.get(k) for k in ("gatewayId", "vpcId", "subnetIds", "securityGroupIds",
                                      "port", "protocol", "domainName", "description")}
    want = {"gatewayId": gateway_id, "vpcId": out["VpcId"], "subnetIds": [out["SubnetId"]],
            "securityGroupIds": [out["GroupId"]], "port": _PORT, "protocol": "HTTP",
            "domainName": domain, "description": _DESCRIPTION}
    assert fields == want, f"GetResponderGateway reads {fields!r}, expected {want!r}"

    # Template tag plus the stack tag CloudFormation propagates, read by the gateway's ARN.
    want_tags = {"sim2real-role": "responder", "sim2real": stack,
                 "aws:cloudformation:stack-name": stack,
                 "aws:cloudformation:logical-id": "Responder",
                 "aws:cloudformation:stack-id": stack_id}
    by_arn = rtb.list_tags_for_resource(resourceArn=arn)["tags"]
    assert by_arn == want_tags, f"ListTagsForResource on the gateway ARN reads {sorted(by_arn)!r}"

    # The gateway's own delete outlasts the helper's per-stack budget, so wait it out here first.
    cf.delete_stack(StackName=stack_id)
    wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"}, timeout_s=2400.0)
    delete_stack(cf, stack_id)
    until(lambda: paginate(rtb, "list_responder_gateways", "gatewayIds"),
          lambda ids: gateway_id not in ids)
    until_raises(lambda: rtb.get_responder_gateway(gatewayId=gateway_id))
    gone = ("ResourceNotFoundException", f"Gateway with id: {gateway_id} is deleted")
    expect_error(lambda: rtb.get_responder_gateway(gatewayId=gateway_id), *gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
