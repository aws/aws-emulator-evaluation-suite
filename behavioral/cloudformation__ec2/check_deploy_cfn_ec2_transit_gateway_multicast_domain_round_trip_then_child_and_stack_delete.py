"""deploy-cfn-ec2-transit-gateway-multicast-domain-round-trip-then-child-and-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-ec2-transit-gateway-multicast-domain-round-trip-then-child-and-stack-delete"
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

_STACK_WAIT_S = 900.0  # a transit gateway and its multicast domain each take minutes to settle
_MCAST_OPTIONS = {
    "Igmpv2Support": "enable",
    "StaticSourcesSupport": "disable",
    "AutoAcceptSharedAssociations": "disable",
}


def _template(label, with_domain=True):
    resources = {"Gateway": {"Type": "AWS::EC2::TransitGateway", "Properties": {
        "Description": label,
        "MulticastSupport": "enable",
        "DefaultRouteTableAssociation": "disable",
        "DefaultRouteTablePropagation": "disable",
        "AutoAcceptSharedAttachments": "disable",
    }}}
    outputs = {"GatewayRef": {"Value": {"Ref": "Gateway"}}}
    if with_domain:
        resources["Domain"] = {"Type": "AWS::EC2::TransitGatewayMulticastDomain", "Properties": {
            "TransitGatewayId": {"Ref": "Gateway"},
            "Options": dict(_MCAST_OPTIONS),
            "Tags": [{"Key": "sim2real-mcast", "Value": label}],
        }}
        outputs.update({
            "DomainRef": {"Value": {"Ref": "Domain"}},
            "DomainArn": {"Value": {"Fn::GetAtt": ["Domain", "TransitGatewayMulticastDomainArn"]}},
            "DomainId": {"Value": {"Fn::GetAtt": ["Domain", "TransitGatewayMulticastDomainId"]}},
            "DomainState": {"Value": {"Fn::GetAtt": ["Domain", "State"]}},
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


def _domains_on(ec2, gateway_id):
    return paginate(ec2, "describe_transit_gateway_multicast_domains",
                    "TransitGatewayMulticastDomains",
                    Filters=[{"Name": "transit-gateway-id", "Values": [gateway_id]}])


def _live(rows):
    return [r for r in rows if r["State"] != "deleted"]


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A CloudFormation multicast domain reads back through EC2 with its options, tags, id and ARN.

    An update dropping it removes it from the still-live transit gateway; the stack delete removes
    the gateway too.
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-cfnmcast-")

    stack_id = create_stack(ctx, cf, stack, _template(stack))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_WAIT_S)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    gateway_id, domain_id = out["GatewayRef"], out["DomainRef"]
    assert out["DomainId"] == domain_id, f"GetAtt Id {out['DomainId']!r} != Ref {domain_id!r}"

    # Ref against the gateway's own domain listing, polled until every listed domain is available.
    listed = until(lambda: _live(_domains_on(ec2, gateway_id)),
                   lambda r: bool(r) and all(d["State"] == "available" for d in r))
    assert [d["TransitGatewayMulticastDomainId"] for d in listed] == [domain_id], (
        f"domains on the gateway {[d['TransitGatewayMulticastDomainId'] for d in listed]!r}, "
        f"Ref {domain_id!r}"
    )
    domain = listed[0]
    arn = (f"arn:{partition}:ec2:{ctx.region}:{ctx.account}:"
           f"transit-gateway-multicast-domain/{domain_id}")
    assert (out["DomainArn"], domain["TransitGatewayMulticastDomainArn"]) == (arn, arn), (
        f"GetAtt Arn {out['DomainArn']!r}, EC2 Arn {domain['TransitGatewayMulticastDomainArn']!r}, "
        f"expected {arn!r}"
    )
    got = (domain["TransitGatewayId"], domain["OwnerId"] == ctx.account, domain["State"],
           out["DomainState"], domain["Options"])
    want = (gateway_id, True, "available", "available", _MCAST_OPTIONS)
    assert got == want, f"domain reads {got!r}, expected {want!r}"
    domain_tags = _user_tags(domain)
    assert domain_tags == {"sim2real": stack, "sim2real-mcast": stack}, f"tags {domain_tags!r}"

    # Child before parent: the update drops only the domain while the gateway stays available.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(stack, with_domain=False))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_WAIT_S)
    assert status == "UPDATE_COMPLETE", f"domain-removing update ended {status!r}"
    remaining = until(lambda: _live(_domains_on(ec2, gateway_id)), lambda r: r == [])
    assert remaining == [], f"domains still on the gateway: {remaining!r}"
    dropped = ("InvalidTransitGatewayMulticastDomainId.NotFound",
               "Transit Gateway Multicast Domain <id> was deleted or does not exist.")
    expect_error(lambda: ec2.describe_transit_gateway_multicast_domains(
        TransitGatewayMulticastDomainIds=[domain_id]), *dropped, domain_id)
    gateway = ec2.describe_transit_gateways(TransitGatewayIds=[gateway_id])["TransitGateways"]
    assert [(g["TransitGatewayId"], g["State"]) for g in gateway] == [(gateway_id, "available")], (
        f"the gateway reads {gateway!r} after its domain was dropped"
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
