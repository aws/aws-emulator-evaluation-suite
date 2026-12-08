"""deploy-iotwireless-wireless-gateway-round-trip-rename-then-stack-delete."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-iotwireless-wireless-gateway-round-trip-rename-then-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "iotwireless"]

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

_GONE = ("ResourceNotFoundException", "Wireless Gateway doesn't exist")
_EUI_GONE = ("ResourceNotFoundException", "Wireless Gateway is not found")
_UPDATE_GONE = ("ResourceNotFoundException", "wireless gateway doesn't exist")


def _template(gateway, eui, description):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Gateway": {"Type": "AWS::IoTWireless::WirelessGateway", "Properties": {
            "Name": gateway,
            "Description": description,
            "LoRaWAN": {"GatewayEui": eui, "RfRegion": "US915"},
            "Tags": [{"Key": "site-label", "Value": "rooftop"}],
        }}},
        "Outputs": {
            "GatewayRef": {"Value": {"Ref": "Gateway"}},
            "GatewayArn": {"Value": {"Fn::GetAtt": ["Gateway", "Arn"]}},
            "GatewayId": {"Value": {"Fn::GetAtt": ["Gateway", "Id"]}},
        },
    })


def _every_page(call, key):
    """All ``key`` rows across NextToken pages; iotwireless list calls have no boto paginator.

    A page with no rows omits ``key``.
    """
    rows, token = [], None
    for _ in range(50):
        page = call(**({"NextToken": token} if token else {}), MaxResults=100)
        rows.extend(page.get(key, []))
        token = page.get("NextToken")
        if not token:
            return rows
    raise AssertionError(f"{key} still paging after 50 pages")


def _listed(iotw, gateway_id):
    return [g for g in _every_page(iotw.list_wireless_gateways, "WirelessGatewayList")
            if g.get("Id") == gateway_id]


def _own_tags(iotw, arn):
    got = iotw.list_tags_for_resource(ResourceArn=arn)["Tags"]
    return {t["Key"]: t["Value"] for t in got if not t["Key"].startswith("aws:")}


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's LoRaWAN gateway reads back through iotwireless by its id and by its gateway EUI.

    An in-place rename and new description keep the same gateway id, and deleting the stack removes
    the gateway: both reads, the list and an update by id stop finding it.
    """
    cf = ctx.client("cloudformation")
    iotw = ctx.client("iotwireless")
    stack = ctx.unique_name("sim2real-cfniotw-gw-")
    gateway = ctx.unique_name("sim2real-cfniotw-g-")
    # A gateway EUI is unique per account: derive 8 hex octets from the run-unique name.
    eui = hashlib.sha256(gateway.encode()).hexdigest()[:16]

    stack_id = create_stack(ctx, cf, stack, _template(gateway, eui, "north mast"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    gateway_id = out["GatewayRef"]
    arn = f"arn:{partition}:iotwireless:{ctx.region}:{ctx.account}:WirelessGateway/{gateway_id}"
    assert out["GatewayId"] == gateway_id, (
        f"GetAtt Id {out['GatewayId']!r} differs from Ref {gateway_id!r}"
    )

    listed = until(lambda: _listed(iotw, gateway_id), bool)
    rows = [(g.get("Name"), g.get("Arn"), g.get("LoRaWAN", {}).get("GatewayEui")) for g in listed]
    assert rows == [(gateway, arn, eui)], f"ListWirelessGateways rows {rows!r}"
    got = iotw.get_wireless_gateway(Identifier=gateway_id, IdentifierType="WirelessGatewayId")
    view = {k: got.get(k) for k in ("Id", "Name", "Arn", "Description")}
    assert view == {"Id": gateway_id, "Name": gateway, "Arn": arn, "Description": "north mast"}, (
        f"GetWirelessGateway {view!r}"
    )
    lorawan = {k: got.get("LoRaWAN", {}).get(k) for k in ("GatewayEui", "RfRegion")}
    assert lorawan == {"GatewayEui": eui, "RfRegion": "US915"}, f"LoRaWAN {lorawan!r}"
    assert out["GatewayArn"] == arn, f"GetAtt Arn {out['GatewayArn']!r}, expected {arn!r}"
    by_eui = iotw.get_wireless_gateway(Identifier=eui, IdentifierType="GatewayEui")
    assert by_eui.get("Id") == gateway_id, (
        f"lookup by GatewayEui returned id {by_eui.get('Id')!r}, expected the Ref"
    )
    seen = _own_tags(iotw, arn)
    assert seen == {"sim2real": stack, "site-label": "rooftop"}, f"tags {seen!r}"

    renamed = f"{gateway}-b"
    cf.update_stack(StackName=stack_id, TemplateBody=_template(renamed, eui, "south mast"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"update ended {status!r}"
    after = iotw.get_wireless_gateway(Identifier=gateway_id, IdentifierType="WirelessGatewayId")
    pair = (after.get("Id"), after.get("Name"), after.get("Description"))
    assert pair == (gateway_id, renamed, "south mast"), f"after update the gateway reads {pair!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: iotw.get_wireless_gateway(
        Identifier=gateway_id, IdentifierType="WirelessGatewayId"))
    expect_error(lambda: iotw.get_wireless_gateway(
        Identifier=gateway_id, IdentifierType="WirelessGatewayId"), *_GONE)
    expect_error(lambda: iotw.get_wireless_gateway(Identifier=eui, IdentifierType="GatewayEui"),
                 *_EUI_GONE)
    expect_error(lambda: iotw.update_wireless_gateway(Id=gateway_id, Description="after delete"),
                 *_UPDATE_GONE)
    remaining = until(lambda: _listed(iotw, gateway_id), lambda r: r == [])
    assert remaining == [], f"ListWirelessGateways still lists the deleted gateway: {remaining!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
