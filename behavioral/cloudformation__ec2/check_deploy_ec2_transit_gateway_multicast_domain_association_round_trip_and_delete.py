"""deploy-ec2-transit-gateway-multicast-domain-association-round-trip-and-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-ec2-transit-gateway-multicast-domain-association-round-trip-and-delete"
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


def expect_error(fn, code, message, undo=None, ids=None):
    """Assert ``fn()`` raises exactly ``(code, message)``, each ``ids`` value shown as its key.

    ``ids`` maps a placeholder such as ``<subnet>`` to the run's id, so the message is fixed text.
    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        text = exc.response["Error"].get("Message") or ""
        for token, value in sorted((ids or {}).items(), key=lambda kv: -len(kv[1])):
            text = text.replace(value, token)
        got = (exc.response["Error"].get("Code"), text)
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_VPC_CIDR = "10.62.0.0/16"
_SUBNET_CIDR = "10.62.1.0/24"
_DOMAIN_OPTIONS = {
    "Igmpv2Support": "disable", "StaticSourcesSupport": "enable",
    "AutoAcceptSharedAssociations": "disable",
}


def _template(name, with_association=True):
    tag = [{"Key": "sim2real-mcast", "Value": name}]
    resources = {
        "Vpc": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": _VPC_CIDR, "Tags": tag}},
        "Subnet": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Vpc"}, "CidrBlock": _SUBNET_CIDR,
            "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]}, "Tags": tag,
        }},
        "Gateway": {"Type": "AWS::EC2::TransitGateway", "Properties": {
            "Description": f"{name} multicast gateway", "MulticastSupport": "enable",
            "Tags": tag,
        }},
        "Domain": {"Type": "AWS::EC2::TransitGatewayMulticastDomain", "Properties": {
            "TransitGatewayId": {"Ref": "Gateway"}, "Options": _DOMAIN_OPTIONS, "Tags": tag,
        }},
        "Attachment": {"Type": "AWS::EC2::TransitGatewayVpcAttachment", "Properties": {
            "TransitGatewayId": {"Ref": "Gateway"}, "VpcId": {"Ref": "Vpc"},
            "SubnetIds": [{"Ref": "Subnet"}], "Tags": tag,
        }},
    }
    outputs = {
        "VpcRef": {"Value": {"Ref": "Vpc"}},
        "SubnetRef": {"Value": {"Ref": "Subnet"}},
        "GatewayRef": {"Value": {"Ref": "Gateway"}},
        "DomainRef": {"Value": {"Ref": "Domain"}},
        "AttachmentRef": {"Value": {"Ref": "Attachment"}},
    }
    if with_association:
        resources["Association"] = {
            "Type": "AWS::EC2::TransitGatewayMulticastDomainAssociation", "Properties": {
                "TransitGatewayMulticastDomainId": {"Ref": "Domain"},
                "TransitGatewayAttachmentId": {"Ref": "Attachment"},
                "SubnetId": {"Ref": "Subnet"},
            },
        }
        outputs.update({
            "AssociationRef": {"Value": {"Ref": "Association"}},
            "AssociationResourceId": {"Value": {"Fn::GetAtt": ["Association", "ResourceId"]}},
            "AssociationResourceType": {"Value": {"Fn::GetAtt": ["Association", "ResourceType"]}},
            "AssociationState": {"Value": {"Fn::GetAtt": ["Association", "State"]}},
        })
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _associations(ec2, domain_id):
    return sorted(
        (a.get("TransitGatewayAttachmentId"), a.get("ResourceId"), a.get("ResourceType"),
         a.get("Subnet", {}).get("SubnetId"), a.get("Subnet", {}).get("State"))
        for a in paginate(ec2, "get_transit_gateway_multicast_domain_associations",
                          "MulticastDomainAssociations", TransitGatewayMulticastDomainId=domain_id)
    )


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stacked transit gateway multicast domain association read back through EC2.

    The domain lists the template's attachment, VPC and subnet as associated; an update dropping
    the association empties the domain, and deleting the stack removes the domain.
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-xsvc-mcastassoc-")

    stack_id = create_stack(ctx, cf, name, _template(name))
    status = wait_stack(cf, stack_id, timeout_s=1200.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    domain_id, attach_id = out["DomainRef"], out["AttachmentRef"]
    vpc_id, subnet_id = out["VpcRef"], out["SubnetRef"]

    # The domain's Ref against the gateway's paginated domain list, with the templated options.
    domains = paginate(ec2, "describe_transit_gateway_multicast_domains",
                       "TransitGatewayMulticastDomains",
                       Filters=[{"Name": "transit-gateway-id", "Values": [out["GatewayRef"]]}])
    got = [(d["TransitGatewayMulticastDomainId"], d["State"], d.get("Options")) for d in domains]
    assert got == [(domain_id, "available", _DOMAIN_OPTIONS)], (
        f"gateway domains {got!r}, expected one available domain with {_DOMAIN_OPTIONS!r}"
    )

    rows = until(lambda: _associations(ec2, domain_id),
                 lambda r: bool(r) and all(x[4] == "associated" for x in r), timeout_s=300.0)
    want = [(attach_id, vpc_id, "vpc", subnet_id, "associated")]
    assert rows == want, f"domain associations {rows!r}, expected {want!r}"
    # The association's identifier joins domain, attachment and subnet; its attributes match EC2.
    ref = (out["AssociationRef"], out["AssociationResourceId"], out["AssociationResourceType"],
           out["AssociationState"])
    want_ref = (f"{domain_id}|{attach_id}|{subnet_id}", vpc_id, "vpc", "associated")
    assert ref == want_ref, f"association Ref and GetAtt {ref!r}, expected {want_ref!r}"

    # Child before parent: dropping the association empties the domain, which still answers.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(name, with_association=False))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"association-dropping update ended {status!r}"
    after = until(lambda: _associations(ec2, domain_id), lambda r: r == [], timeout_s=120.0)
    assert after == [], f"domain still lists {after!r} after the association was dropped"
    association_gone = (
        "InvalidTransitGatewayMulticastDomainAssociation.NotFound",
        "Subnet <subnet> is not associated to Transit Gateway Multicast Domain <domain>.",
    )
    expect_error(
        lambda: ec2.disassociate_transit_gateway_multicast_domain(
            TransitGatewayMulticastDomainId=domain_id, TransitGatewayAttachmentId=attach_id,
            SubnetIds=[subnet_id]),
        *association_gone, ids={"<subnet>": subnet_id, "<domain>": domain_id},
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: _associations(ec2, domain_id))
    domain_gone = (
        "InvalidTransitGatewayMulticastDomainId.NotFound",
        "Transit Gateway Multicast Domain <domain> was deleted or does not exist.",
    )
    expect_error(lambda: _associations(ec2, domain_id), *domain_gone, ids={"<domain>": domain_id})


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
