"""deploy-hosted-zone-association-reads-back-renames-and-detaches."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-hosted-zone-association-reads-back-renames-and-detaches"
GROUP = "deploy"
SERVICES = ["cloudformation", "route53globalresolver"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack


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


def until_absent(fn, code, message, timeout_s=90.0):
    """Poll ``fn()`` every 2 s while it succeeds; the first error must be exactly (code, message).

    Any other error fails at once rather than standing for "gone"; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError as exc:
            got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
            assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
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


# ---- Check-specific: the template, then run(). ----

# Global Resolver resources are created and managed only through US East (Ohio), whatever Region
# the resolver serves, so the stack and every read go there.
_CONTROL_REGION = "us-east-2"
_STACK_WAIT_S = 1500.0
# A global resolver answers from at least two Regions.
_SERVING_REGIONS = ("us-east-2", "us-west-2")


def _resolver_client(ctx):
    """The Global Resolver control plane, whose api.aws host botocore does not resolve itself."""
    return ctx.client(
        "route53globalresolver",
        region=_CONTROL_REGION,
        endpoint_url=ctx.service_url(f"https://route53globalresolver.{_CONTROL_REGION}.api.aws"),
        config=Config(retries={"max_attempts": 6, "mode": "standard"}),
    )


def _template(zone_name, link_name, with_link=True):
    resources = {
        "Net": {"Type": "AWS::EC2::VPC", "Properties": {
            "CidrBlock": "10.83.0.0/16", "EnableDnsSupport": True, "EnableDnsHostnames": True,
        }},
        "Zone": {"Type": "AWS::Route53::HostedZone", "Properties": {
            "Name": zone_name,
            "VPCs": [{"VPCId": {"Ref": "Net"}, "VPCRegion": {"Ref": "AWS::Region"}}],
        }},
        "Resolver": {"Type": "AWS::Route53GlobalResolver::GlobalResolver", "Properties": {
            "Name": f"{link_name}-gr",
            "Regions": list(_SERVING_REGIONS),
        }},
        "View": {"Type": "AWS::Route53GlobalResolver::DnsView", "Properties": {
            "Name": f"{link_name}-view",
            "GlobalResolverId": {"Fn::GetAtt": ["Resolver", "GlobalResolverId"]},
        }},
    }
    outputs = {
        "ZoneId": {"Value": {"Ref": "Zone"}},
        "ViewArn": {"Value": {"Fn::GetAtt": ["View", "Arn"]}},
        "ViewId": {"Value": {"Fn::GetAtt": ["View", "DnsViewId"]}},
    }
    if with_link:
        resources["Link"] = {"Type": "AWS::Route53GlobalResolver::HostedZoneAssociation",
                             "Properties": {
                                 "Name": link_name,
                                 "HostedZoneId": {"Ref": "Zone"},
                                 "ResourceArn": {"Fn::GetAtt": ["View", "Arn"]},
                             }}
        outputs["LinkRef"] = {"Value": {"Ref": "Link"}}
        outputs["LinkId"] = {"Value": {"Fn::GetAtt": ["Link", "HostedZoneAssociationId"]}}
        outputs["LinkZoneName"] = {"Value": {"Fn::GetAtt": ["Link", "HostedZoneName"]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09",
                       "Resources": resources, "Outputs": outputs})


def _absent(link_id):
    return ("ResourceNotFoundException",
            f"[GR-ERR00309] No HostedZoneAssociation found with the ID: {link_id}")


def _links_of_view(gr, view_arn):
    return paginate(gr, "list_hosted_zone_associations", "hostedZoneAssociations",
                    resourceArn=view_arn)


def _shape(link):
    return {k: link.get(k) for k in ("id", "resourceArn", "hostedZoneId", "hostedZoneName",
                                     "name", "status")}


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A HostedZoneAssociation added by stack update reads back through Global Resolver with its
    zone and view, renames in place, and is gone (view still answering) once an update drops it.
    """
    cf = ctx.client("cloudformation", region=_CONTROL_REGION)
    gr = _resolver_client(ctx)
    r53 = ctx.client("route53")
    stack = ctx.unique_name("sim2real-cfngrhza-")
    link_name = ctx.unique_name("sim2real-hza-")
    zone_name = f"{link_name}.example.com"

    # The zone and the view settle first; the association joins them in an update.
    stack_id = create_stack(ctx, cf, stack, _template(zone_name, link_name, with_link=False))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_WAIT_S)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    cf.update_stack(StackName=stack_id, TemplateBody=_template(zone_name, link_name))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_WAIT_S)
    assert status == "UPDATE_COMPLETE", (
        f"association-adding update ended {status!r}: "
        f"{decisive_rows(stack_events(cf, stack_id), 'Link')!r}"
    )
    out = stack_outputs(cf, stack_id)
    zone_id = out["ZoneId"]
    # The association reports the zone's name as Route 53 holds it.
    held_name = r53.get_hosted_zone(Id=zone_id)["HostedZone"]["Name"]

    listed = until(lambda: _links_of_view(gr, out["ViewArn"]),
                   lambda rows: [r.get("status") for r in rows] == ["OPERATIONAL"])
    assert [r["id"] for r in listed] == [out["LinkRef"]], (
        f"the view lists associations {[r.get('id') for r in listed]!r}, Ref {out['LinkRef']!r}"
    )
    assert out["LinkId"] == out["LinkRef"], (
        f"GetAtt HostedZoneAssociationId {out['LinkId']!r} != Ref {out['LinkRef']!r}"
    )
    got = gr.get_hosted_zone_association(hostedZoneAssociationId=out["LinkRef"])
    want = {"id": out["LinkRef"], "resourceArn": out["ViewArn"], "hostedZoneId": zone_id,
            "hostedZoneName": held_name, "name": link_name, "status": "OPERATIONAL"}
    assert _shape(got) == want, f"the association reads {_shape(got)!r}, expected {want!r}"
    assert out["LinkZoneName"] == got["hostedZoneName"], (
        f"GetAtt HostedZoneName {out['LinkZoneName']!r} != {got['hostedZoneName']!r}"
    )

    # Name updates with no interruption: the same association id carries the new name.
    renamed = f"{link_name}-b"
    template = json.loads(_template(zone_name, link_name))
    template["Resources"]["Link"]["Properties"]["Name"] = renamed
    cf.update_stack(StackName=stack_id, TemplateBody=json.dumps(template))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_WAIT_S)
    assert status == "UPDATE_COMPLETE", f"rename update ended {status!r}"
    after = until(
        lambda: gr.get_hosted_zone_association(hostedZoneAssociationId=out["LinkRef"]),
        lambda r: (r.get("name"), r.get("status")) == (renamed, "OPERATIONAL"),
        timeout_s=300.0,
    )
    assert _shape(after) == dict(want, name=renamed), (
        f"after the rename the association reads {_shape(after)!r}"
    )

    # Dropping only the association detaches the zone while the view still answers.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(zone_name, link_name, False))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_WAIT_S)
    assert status == "UPDATE_COMPLETE", f"association-removing update ended {status!r}"
    until_absent(lambda: gr.get_hosted_zone_association(hostedZoneAssociationId=out["LinkRef"]),
                 *_absent(out["LinkRef"]), timeout_s=300.0)
    remaining = until(lambda: _links_of_view(gr, out["ViewArn"]), lambda rows: rows == [])
    assert remaining == [], f"the view still lists {remaining!r}"
    view = until(lambda: gr.get_dns_view(dnsViewId=out["ViewId"]),
                 lambda v: v.get("status") == "OPERATIONAL", timeout_s=300.0)
    assert (view["id"], view["arn"]) == (out["ViewId"], out["ViewArn"]), (
        f"the view reads id {view['id']!r} and ARN {view['arn']!r}"
    )

    delete_stack(cf, stack_id)
    until_absent(lambda: gr.get_dns_view(dnsViewId=out["ViewId"]), "ResourceNotFoundException",
                 f"[GR-ERR00309] No DnsView found with the ID: {out['ViewId']}", timeout_s=300.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
