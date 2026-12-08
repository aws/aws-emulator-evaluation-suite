"""deploy-iotwireless-wireless-gateway-duplicate-eui-rejected."""
from __future__ import annotations

import hashlib
import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-iotwireless-wireless-gateway-duplicate-eui-rejected"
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
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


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


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


# ---- Check-specific: the template, then run(). ----

_REJECTED = (
    "Cannot complete the step because resource already exists, with resource type "
    "WirelessGateway, resource Id <name> "
    "(Service: IotWireless, Status Code: 409, Request ID: <id>) (SDK Attempt Count: <n>)",
    "AlreadyExists",
)


def _template(gateway, eui):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Gateway": {"Type": "AWS::IoTWireless::WirelessGateway", "Properties": {
            "Name": gateway,
            "LoRaWAN": {"GatewayEui": eui, "RfRegion": "EU868"},
        }}},
        "Outputs": {"GatewayRef": {"Value": {"Ref": "Gateway"}}},
    })


def _every_page(call, key):
    """All ``key`` rows across NextToken pages; iotwireless list calls have no boto paginator."""
    rows, token = [], None
    for _ in range(50):
        page = call(**({"NextToken": token} if token else {}), MaxResults=100)
        rows.extend(page[key])
        token = page.get("NextToken")
        if not token:
            return rows
    raise AssertionError(f"{key} still paging after 50 pages")


def _holders(iotw, eui):
    rows = _every_page(iotw.list_wireless_gateways, "WirelessGatewayList")
    return sorted((g.get("Name"), g.get("Id")) for g in rows
                  if g.get("LoRaWAN", {}).get("GatewayEui") == eui)


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack declaring a gateway EUI another gateway already holds fails and rolls back.

    iotwireless still lists only the holder; once the holder's stack is gone the same template deploys.
    """
    cf = ctx.client("cloudformation")
    iotw = ctx.client("iotwireless")
    holder = ctx.unique_name("sim2real-cfniotw-dup-a-")
    second = ctx.unique_name("sim2real-cfniotw-dup-b-")
    eui = hashlib.sha256(holder.encode()).hexdigest()[:16]

    # Positive control: the first stack takes the EUI.
    holder_id = create_stack(ctx, cf, holder, _template(holder, eui))
    status = wait_stack(cf, holder_id)
    assert status == "CREATE_COMPLETE", (
        f"holder stack ended {status!r}: {decisive_rows(stack_events(cf, holder_id))!r}"
    )
    holder_gw = stack_outputs(cf, holder_id)["GatewayRef"]
    held = until(lambda: _holders(iotw, eui), bool)
    assert held == [(holder, holder_gw)], f"gateways holding the EUI: {held!r}"

    dup_id = create_stack(ctx, cf, second, _template(second, eui))
    status = wait_stack(cf, dup_id)
    assert status == "ROLLBACK_COMPLETE", f"duplicate-EUI stack ended {status!r}"
    rows = validation_rows(cf, dup_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    got = handler_reason(failed_reason(stack_events(cf, dup_id), "Gateway"),
                         ctx.account, holder, second, holder_gw, eui)
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"
    # The EUI lookup names the one gateway bound to it, so a leaked duplicate cannot hide behind a
    # list that has not caught up.
    by_eui = iotw.get_wireless_gateway(Identifier=eui, IdentifierType="GatewayEui")
    bound = (by_eui.get("Name"), by_eui.get("Id"), by_eui.get("LoRaWAN", {}).get("GatewayEui"))
    assert bound == (holder, holder_gw, eui), f"after the refusal the EUI resolves to {bound!r}"
    held = _holders(iotw, eui)
    assert held == [(holder, holder_gw)], f"after the refusal the EUI is held by {held!r}"

    # Restore: free the EUI, then the identical template deploys and its gateway takes the EUI.
    delete_stack(cf, holder_id)
    retry = ctx.unique_name("sim2real-cfniotw-dup-c-")
    retry_id = create_stack(ctx, cf, retry, _template(second, eui))
    status = wait_stack(cf, retry_id)
    assert status == "CREATE_COMPLETE", (
        f"retry stack ended {status!r}: {decisive_rows(stack_events(cf, retry_id))!r}"
    )
    retry_gw = stack_outputs(cf, retry_id)["GatewayRef"]
    held = until(lambda: _holders(iotw, eui), lambda r: [i for _, i in r] == [retry_gw])
    assert held == [(second, retry_gw)], f"after the holder left the EUI is held by {held!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
