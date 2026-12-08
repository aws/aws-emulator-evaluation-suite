"""deploy-mediaconnect-gateway-reads-back-networks-then-deleted-with-stack."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-mediaconnect-gateway-reads-back-networks-then-deleted-with-stack"
GROUP = "deploy"
SERVICES = ["cloudformation", "mediaconnect"]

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


# ---- Check-specific: the template, then run(). ----

_EGRESS = ["10.40.8.0/24", "10.40.9.0/24"]
_NETWORKS = [{"Name": "sim2real-studio-a", "CidrBlock": "172.20.0.0/16"},
             {"Name": "sim2real-studio-b", "CidrBlock": "172.21.0.0/16"}]


def _template(gateway_name):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Gateway": {"Type": "AWS::MediaConnect::Gateway", "Properties": {
            "Name": gateway_name, "EgressCidrBlocks": _EGRESS, "Networks": _NETWORKS,
        }}},
        "Outputs": {
            "GatewayRef": {"Value": {"Ref": "Gateway"}},
            "GatewayArn": {"Value": {"Fn::GetAtt": ["Gateway", "GatewayArn"]}},
            "GatewayState": {"Value": {"Fn::GetAtt": ["Gateway", "GatewayState"]}},
        },
    })


def _listed(mc, gateway_arn):
    """``(name, state)`` of each ListGateways row carrying ``gateway_arn``."""
    return [(g["Name"], g["GatewayState"]) for g in paginate(mc, "list_gateways", "Gateways")
            if g["GatewayArn"] == gateway_arn]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation MediaConnect gateway reads back through MediaConnect with its networks.

    Ref, GatewayArn and GatewayState match ListGateways and DescribeGateway; deleting the stack
    leaves the gateway DELETED in both reads, and a repeat DeleteGateway keeps it DELETED.
    """
    cf = ctx.client("cloudformation")
    mc = ctx.client("mediaconnect")
    stack = ctx.unique_name("sim2real-cfnmc-gw-")
    gateway_name = ctx.unique_name("sim2real-cfnmc-gw-g-")

    stack_id = create_stack(ctx, cf, stack, _template(gateway_name))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    arn = out["GatewayRef"]
    partition = stack_id.split(":")[1]
    arn_shape = re.compile(
        rf"arn:{partition}:mediaconnect:{ctx.region}:{ctx.account}:gateway:[A-Za-z0-9-]+:"
        + re.escape(gateway_name)
    )
    assert arn_shape.fullmatch(arn), f"Ref is not this gateway's ARN: {arn!r}"
    assert out["GatewayArn"] == arn, f"GetAtt GatewayArn {out['GatewayArn']!r} != Ref"

    # Ref against an independent paginated list, polled until the gateway is listed.
    listed = until(lambda: _listed(mc, arn), bool)
    assert listed == [(gateway_name, out["GatewayState"])], (
        f"ListGateways rows {listed!r}, GetAtt GatewayState {out['GatewayState']!r}"
    )
    gw = until(lambda: mc.describe_gateway(GatewayArn=arn)["Gateway"],
               lambda g: g.get("GatewayState") == "ACTIVE")
    got = {"GatewayArn": gw.get("GatewayArn"), "Name": gw.get("Name"),
           "EgressCidrBlocks": sorted(gw.get("EgressCidrBlocks", [])),
           "Networks": {n["Name"]: n.get("CidrBlock") for n in gw.get("Networks", [])}}
    want = {"GatewayArn": arn, "Name": gateway_name, "EgressCidrBlocks": sorted(_EGRESS),
            "Networks": {n["Name"]: n["CidrBlock"] for n in _NETWORKS}}
    assert got == want, f"DescribeGateway reads {got!r}, expected {want!r}"
    assert out["GatewayState"] == "ACTIVE", f"GetAtt GatewayState {out['GatewayState']!r}"

    delete_stack(cf, stack_id)
    state = until(lambda: mc.describe_gateway(GatewayArn=arn)["Gateway"]["GatewayState"],
                  lambda s: s == "DELETED")
    assert state == "DELETED", f"the stack's gateway after stack delete is {state!r}"
    # A deleted gateway stays listed, in its terminal DELETED state.
    rows = until(lambda: _listed(mc, arn), lambda r: [s for _, s in r] == ["DELETED"])
    assert rows == [(gateway_name, "DELETED")], f"ListGateways after delete: {rows!r}"
    # A repeat delete of the retained record is accepted and never revives it.
    again = mc.delete_gateway(GatewayArn=arn)
    assert again.get("GatewayArn") == arn, f"repeat DeleteGateway names {again.get('GatewayArn')!r}"
    state = mc.describe_gateway(GatewayArn=arn)["Gateway"]["GatewayState"]
    assert state == "DELETED", f"after the repeat delete the gateway is {state!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
