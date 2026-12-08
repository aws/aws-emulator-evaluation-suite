"""deploy-networkmanager-direct-connect-gateway-attachment-round-trip-and-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-networkmanager-direct-connect-gateway-attachment-round-trip-and-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "networkmanager"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 1500.0  # per stack: a core network delete, inside the 3600 s cleanup budget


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

_GONE = ("ResourceNotFoundException", "Resource not found.")
_SEGMENT = "hybrid"
# The gateway's ASN sits outside the core network's range, as Cloud WAN requires.
_CORE_ASNS = "64600-64610"
_GATEWAY_ASN = "65010"
_CREATE_S = 1700.0
_UPDATE_S = 1200.0


def _policy(region):
    return {
        "version": "2021.12",
        "core-network-configuration": {
            "asn-ranges": [_CORE_ASNS],
            "edge-locations": [{"location": region}],
        },
        "segments": [{"name": _SEGMENT, "require-attachment-acceptance": False}],
        "attachment-policies": [{
            "rule-number": 100,
            "conditions": [{"type": "any"}],
            "action": {"association-method": "constant", "segment": _SEGMENT},
        }],
    }


def _template(region, run_name, with_attachment=True):
    resources = {
        "Global": {"Type": "AWS::NetworkManager::GlobalNetwork", "Properties": {
            "Description": f"{run_name} global network",
        }},
        "Core": {"Type": "AWS::NetworkManager::CoreNetwork", "Properties": {
            "GlobalNetworkId": {"Ref": "Global"},
            "Description": f"{run_name} core network",
            "PolicyDocument": _policy(region),
        }},
        "Gateway": {"Type": "AWS::DirectConnect::DirectConnectGateway", "Properties": {
            "DirectConnectGatewayName": f"{run_name}-dxgw",
            "AmazonSideAsn": _GATEWAY_ASN,
        }},
    }
    outputs = {
        "CoreId": {"Value": {"Fn::GetAtt": ["Core", "CoreNetworkId"]}},
        "CoreArn": {"Value": {"Fn::GetAtt": ["Core", "CoreNetworkArn"]}},
        "GatewayArn": {"Value": {"Ref": "Gateway"}},
    }
    if with_attachment:
        resources["Attachment"] = {
            "Type": "AWS::NetworkManager::DirectConnectGatewayAttachment",
            "Properties": {
                "CoreNetworkId": {"Fn::GetAtt": ["Core", "CoreNetworkId"]},
                "DirectConnectGatewayArn": {"Ref": "Gateway"},
                "EdgeLocations": [region],
                "Tags": [{"Key": "sim2real-dx-attachment", "Value": run_name}],
            },
        }
        outputs.update({
            "AttachmentRef": {"Value": {"Ref": "Attachment"}},
            "AttachmentId": {"Value": {"Fn::GetAtt": ["Attachment", "AttachmentId"]}},
            "AttachmentType": {"Value": {"Fn::GetAtt": ["Attachment", "AttachmentType"]}},
            "AttachmentOwner": {"Value": {"Fn::GetAtt": ["Attachment", "OwnerAccountId"]}},
            "AttachmentSegment": {"Value": {"Fn::GetAtt": ["Attachment", "SegmentName"]}},
            "AttachmentResource": {"Value": {"Fn::GetAtt": ["Attachment", "ResourceArn"]}},
        })
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": outputs,
    })


def _own_tags(tag_list):
    """The attachment's tags as a dict, without CloudFormation's own aws:* system tags."""
    return {t["Key"]: t["Value"] for t in tag_list if not t["Key"].startswith("aws:")}


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation Direct Connect gateway attachment joins its core network's segment as declared.

    Network Manager lists the attachment by its Ref with the template's gateway, edge, tags and
    segment; dropping it from the stack deletes it while the core network stays, as does the stack.
    """
    cf = ctx.client("cloudformation")
    nm = ctx.client("networkmanager")
    stack = ctx.unique_name("sim2real-cfnnm-dxa-")

    stack_id = create_stack(ctx, cf, stack, _template(ctx.region, stack))
    status = wait_stack(cf, stack_id, timeout_s=_CREATE_S)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    att_id, core_id = out["AttachmentRef"], out["CoreId"]
    assert out["AttachmentId"] == att_id, (
        f"GetAtt AttachmentId {out['AttachmentId']!r} differs from Ref {att_id!r}"
    )

    # Ref against an independent, paginated listing of the core network's gateway attachments.
    listed = until(
        lambda: [a["AttachmentId"] for a in paginate(
            nm, "list_attachments", "Attachments", CoreNetworkId=core_id,
            AttachmentType="DIRECT_CONNECT_GATEWAY")],
        lambda ids: att_id in ids,
    )
    assert listed == [att_id], f"core network lists gateway attachments {listed!r}, Ref {att_id!r}"

    got = nm.get_direct_connect_gateway_attachment(AttachmentId=att_id)
    dx = got["DirectConnectGatewayAttachment"]
    att = dx["Attachment"]
    assert dx["DirectConnectGatewayArn"] == out["GatewayArn"], (
        f"attachment names gateway {dx['DirectConnectGatewayArn']!r}, "
        f"the stack's gateway Ref is {out['GatewayArn']!r}"
    )
    shape = {k: att.get(k) for k in (
        "AttachmentId", "CoreNetworkId", "CoreNetworkArn", "AttachmentType", "State",
        "EdgeLocations", "SegmentName", "OwnerAccountId")}
    want = {
        "AttachmentId": att_id, "CoreNetworkId": core_id, "CoreNetworkArn": out["CoreArn"],
        "AttachmentType": "DIRECT_CONNECT_GATEWAY", "State": "AVAILABLE",
        "EdgeLocations": [ctx.region], "SegmentName": _SEGMENT, "OwnerAccountId": ctx.account,
    }
    assert shape == want, f"Network Manager reads the attachment as {shape!r}, expected {want!r}"
    gatt = {k: out[f"Attachment{k}"] for k in ("Type", "Owner", "Segment", "Resource")}
    want_gatt = {"Type": att["AttachmentType"], "Owner": att["OwnerAccountId"],
                 "Segment": att["SegmentName"], "Resource": att.get("ResourceArn")}
    assert gatt == want_gatt, f"GetAtt values {gatt!r}, Network Manager reads {want_gatt!r}"
    own = _own_tags(att.get("Tags", []))
    assert own == {"sim2real": stack, "sim2real-dx-attachment": stack}, f"attachment tags {own!r}"

    # Child before parent: an update dropping only the attachment deletes it; the core network stays.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(ctx.region, stack, with_attachment=False))
    status = wait_stack(cf, stack_id, timeout_s=_UPDATE_S)
    assert status == "UPDATE_COMPLETE", (
        f"attachment-dropping update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    until_raises(lambda: nm.get_direct_connect_gateway_attachment(AttachmentId=att_id), 600.0)
    expect_error(lambda: nm.get_direct_connect_gateway_attachment(AttachmentId=att_id), *_GONE)
    core = nm.get_core_network(CoreNetworkId=core_id)["CoreNetwork"]
    assert (core["CoreNetworkId"], core["State"]) == (core_id, "AVAILABLE"), (
        f"after dropping the attachment the core network reads {core.get('State')!r}"
    )
    remaining = until(
        lambda: [a["AttachmentId"] for a in paginate(
            nm, "list_attachments", "Attachments", CoreNetworkId=core_id)],
        lambda ids: att_id not in ids,
    )
    assert remaining == [], f"the core network still lists attachments {remaining!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: nm.get_core_network(CoreNetworkId=core_id), 600.0)
    expect_error(lambda: nm.get_core_network(CoreNetworkId=core_id), *_GONE)
    expect_error(lambda: nm.get_direct_connect_gateway_attachment(AttachmentId=att_id), *_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
